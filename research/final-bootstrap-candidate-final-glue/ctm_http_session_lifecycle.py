"""Candidate-Final-only custody for CTM Streamable HTTP sessions.

The sealed Candidate source archive deliberately remains unchanged.  This
module is loaded only by the Candidate-Final overlay and adds the missing
``DELETE /mcp`` lifecycle to the already literal loopback route.  It also
keeps the one HTTP Runtime that owns a running CTM process in the current
Gateway worker's memory until a terminal control operation releases it.

Raw CTM HTTP and process identifiers are never returned from this module,
stored in SQLite, or used to recover ownership after a worker restart.
"""

from __future__ import annotations

import asyncio
import atexit
import hashlib
import http.client
import json
import math
import socket
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar, cast

from candidate_loopback_backend import (
    LOOPBACK_HOST,
    LOOPBACK_PATH,
    LOOPBACK_PORT,
    _LiteralLoopbackHTTPConnection,
)
from harness_gateway.core.contracts import (
    MAX_TOOL_RESULT_BYTES,
    ToolAdapterId,
    ToolEffect,
    ToolFailureCode,
    ToolInvocation,
    ToolResult,
    ToolTextContent,
    ToolUnknownReason,
    canonicalize_tool_json,
    tool_argument_facts,
)
from harness_gateway.tools import coding_tools_adapter as _adapter
from harness_gateway.tools import coding_tools_client as _client
from harness_gateway.tools.broker import ToolAdapterOutcomeUnknown, ToolAdapterResult
from harness_gateway.tools.coding_tools_catalog import (
    ArgumentTransform,
    CatalogFailure,
    CatalogGateError,
    parse_strict_json,
)
from harness_gateway.tools.session_runtime import (
    SessionRuntimeEntry,
    SessionRuntimeRegistry,
)


MAX_RETAINED_CTM_OWNERS = 8
RETAINED_OWNER_IDLE_SECONDS = 300.0
MAX_INFLIGHT_CTM_HTTP_CLIENTS = 32
MAX_PENDING_DELETE_RETRIES = 16
MAX_DELETE_ATTEMPTS = 3
DELETE_RETRY_DELAY_SECONDS = 0.05
DELETE_TIMEOUT_SECONDS = 1.0
MAX_DELETE_RESPONSE_BYTES = 65_536

_T = TypeVar("_T")


class CandidateSessionCapacityError(RuntimeError):
    """A bounded private owner pool has no safe slot."""


class CandidateSessionOwnershipError(RuntimeError):
    """A private HTTP owner is absent or no longer usable."""


def _valid_http_session_id(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError:
        return None
    if len(encoded) > 4_096 or any(byte < 0x21 or byte == 0x7F for byte in encoded):
        return None
    return value


def literal_loopback_delete(session_id: str) -> bool:
    """Delete one exact CTM HTTP Runtime without DNS, proxy, TLS, or bearer.

    The boolean is private cleanup state only.  It deliberately contains no
    session material and callers must not turn a cleanup failure into a public
    response detail.
    """

    validated = _valid_http_session_id(session_id)
    if validated is None:
        return False
    connection = _LiteralLoopbackHTTPConnection(
        LOOPBACK_HOST, LOOPBACK_PORT, timeout=DELETE_TIMEOUT_SECONDS
    )
    response: http.client.HTTPResponse | None = None
    try:
        connection.connect()
        sock = connection.sock
        if sock is None or sock.getpeername()[0] != LOOPBACK_HOST:
            return False
        connection.putrequest(
            "DELETE", LOOPBACK_PATH, skip_host=True, skip_accept_encoding=True
        )
        connection.putheader("Host", LOOPBACK_HOST)
        connection.putheader("Mcp-Session-Id", validated)
        connection.putheader("Content-Length", "0")
        connection.endheaders()
        response = connection.getresponse()
        body = response.read(MAX_DELETE_RESPONSE_BYTES + 1)
        if len(body) > MAX_DELETE_RESPONSE_BYTES:
            return False
        return response.status in {200, 202, 204, 404}
    except (OSError, socket.timeout, http.client.HTTPException):
        return False
    finally:
        if response is not None:
            response.close()
        connection.close()


@dataclass(slots=True)
class _DeleteRetry:
    session_id: str
    attempts: int


class LoopbackSessionCleanup:
    """Bounded private retry worker for failed CTM ``DELETE /mcp`` calls."""

    def __init__(
        self,
        *,
        deleter: Callable[[str], bool] = literal_loopback_delete,
        max_inflight: int = MAX_INFLIGHT_CTM_HTTP_CLIENTS,
        max_pending: int = MAX_PENDING_DELETE_RETRIES,
        max_attempts: int = MAX_DELETE_ATTEMPTS,
        retry_delay_seconds: float = DELETE_RETRY_DELAY_SECONDS,
    ) -> None:
        if (
            not callable(deleter)
            or type(max_inflight) is not int
            or type(max_pending) is not int
            or type(max_attempts) is not int
            or max_inflight < 1
            or max_pending < 1
            or max_attempts < 1
            or type(retry_delay_seconds) not in {int, float}
            or not 0 < float(retry_delay_seconds) <= 5.0
        ):
            raise ValueError("Candidate cleanup configuration is invalid")
        self._deleter = deleter
        self._max_inflight = max_inflight
        self._max_pending = max_pending
        self._max_attempts = max_attempts
        self._retry_delay_seconds = float(retry_delay_seconds)
        self._lock = threading.RLock()
        self._pending: deque[_DeleteRetry] = deque()
        self._wake = threading.Event()
        self._stopped = threading.Event()
        self._thread: threading.Thread | None = None
        self._succeeded = 0
        self._deferred = 0
        self._dropped = 0
        self._reaper_failures = 0
        self._inflight = 0

    def _attempt(self, session_id: str) -> bool:
        try:
            return bool(self._deleter(session_id))
        except BaseException:
            return False

    def _ensure_reaper_locked(self) -> None:
        thread = self._thread
        if thread is not None and thread.is_alive():
            return
        if self._stopped.is_set():
            return
        self._thread = threading.Thread(
            target=self._reaper_loop,
            name="candidate-ctm-delete-reaper",
            daemon=True,
        )
        self._thread.start()

    def _enqueue(self, session_id: str) -> None:
        with self._lock:
            if len(self._pending) >= self._max_pending:
                self._dropped += 1
                return
            self._pending.append(_DeleteRetry(session_id, 1))
            self._deferred += 1
            self._ensure_reaper_locked()
            self._wake.set()

    async def close_async(self, session_id: object) -> None:
        validated = _valid_http_session_id(session_id)
        if validated is None:
            return
        try:
            succeeded = await asyncio.to_thread(self._attempt, validated)
        except BaseException:
            succeeded = False
        if succeeded:
            with self._lock:
                self._succeeded += 1
            return
        self._enqueue(validated)

    def acquire_client(self) -> None:
        with self._lock:
            if (
                self._stopped.is_set()
                or len(self._pending) >= self._max_pending
                or self._inflight >= self._max_inflight
            ):
                raise _client.CodingToolsClientError(
                    _client.CodingToolsClientFailure.TRANSPORT_REJECTED
                )
            self._inflight += 1

    def release_client(self) -> None:
        with self._lock:
            if self._inflight > 0:
                self._inflight -= 1

    def _reaper_loop(self) -> None:
        while not self._stopped.is_set():
            self._wake.wait(self._retry_delay_seconds)
            self._wake.clear()
            try:
                with self._lock:
                    retry = self._pending.popleft() if self._pending else None
                if retry is None:
                    continue
                if self._attempt(retry.session_id):
                    with self._lock:
                        self._succeeded += 1
                    continue
                if retry.attempts < self._max_attempts:
                    with self._lock:
                        self._pending.append(_DeleteRetry(retry.session_id, retry.attempts + 1))
                    self._wake.set()
                else:
                    with self._lock:
                        self._dropped += 1
            except BaseException:
                with self._lock:
                    self._reaper_failures += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "pending": len(self._pending),
                "succeeded": self._succeeded,
                "deferred": self._deferred,
                "dropped": self._dropped,
                "reaper_failures": self._reaper_failures,
                "inflight": self._inflight,
            }

    def close(self) -> None:
        self._stopped.set()
        self._wake.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=DELETE_TIMEOUT_SECONDS)


_CLEANUP = LoopbackSessionCleanup()
_TRANSPORT_PATCH_LOCK = threading.RLock()


class _CleanupAdmittedClient:
    def __init__(self, client: object, cleanup: LoopbackSessionCleanup) -> None:
        self._client = client
        self._cleanup = cleanup
        self._released = False
        self._lock = threading.RLock()

    def __getattr__(self, name: str) -> object:
        return getattr(self._client, name)

    def _release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._cleanup.release_client()

    async def __aenter__(self) -> "_CleanupAdmittedClient":
        entered = getattr(self._client, "__aenter__", None)
        if not callable(entered):
            self._release()
            raise CandidateSessionOwnershipError("Candidate client lifecycle is unavailable")
        try:
            await entered()
        except BaseException:
            self._release()
            raise
        return self

    async def __aexit__(self, exc_type: object, exc_value: object, traceback: object) -> object:
        exited = getattr(self._client, "__aexit__", None)
        try:
            if callable(exited):
                return await exited(exc_type, exc_value, traceback)
            return None
        finally:
            self._release()

    async def discover(self) -> object:
        discover = getattr(self._client, "discover", None)
        if not callable(discover):
            self._release()
            raise CandidateSessionOwnershipError("Candidate discovery is unavailable")
        try:
            return await discover()
        except BaseException:
            self._release()
            raise


def cleanup_guarded_client_factory(factory: Callable[[str], object]) -> Callable[[str], object]:
    if not callable(factory):
        raise ValueError("Candidate client factory is invalid")

    def guarded(mode: str) -> object:
        _CLEANUP.acquire_client()
        try:
            client = factory(mode)
        except BaseException:
            _CLEANUP.release_client()
            raise
        return _CleanupAdmittedClient(client, _CLEANUP)

    return guarded


def install_transport_cleanup() -> None:
    transport_type = _client.PostOnlyMCPTransport
    with _TRANSPORT_PATCH_LOCK:
        if getattr(transport_type, "_candidate_final_delete_cleanup", False):
            return
        original_exit = transport_type.__aexit__

        async def candidate_exit(
            self: object, exc_type: object, exc_value: object, traceback: object
        ) -> None:
            session_id = getattr(self, "_session_id", None)
            try:
                await original_exit(self, exc_type, exc_value, traceback)
            finally:
                setattr(self, "_session_id", None)
                await _CLEANUP.close_async(session_id)

        transport_type.__aexit__ = candidate_exit
        setattr(transport_type, "_candidate_final_delete_cleanup", True)


class OwnedCTMClient:
    def __init__(self, client_factory: Callable[[str], object], mode: str) -> None:
        if not callable(client_factory) or not isinstance(mode, str):
            raise ValueError("Candidate owner configuration is invalid")
        self._client_factory = client_factory
        self._mode = mode
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, name="candidate-ctm-owned-client", daemon=True)
        self._client: object | None = None
        self._closed = False
        self._started = False
        self._state_lock = threading.RLock()
        self._call_lock = threading.RLock()
        self._last_used = time.monotonic()
        self._running = False

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        try:
            self._loop.run_forever()
        finally:
            try:
                self._loop.run_until_complete(self._loop.shutdown_asyncgens())
            finally:
                self._loop.close()

    async def _open(self) -> None:
        client = self._client_factory(self._mode)
        entered = getattr(client, "__aenter__", None)
        if not callable(entered):
            raise CandidateSessionOwnershipError("Candidate client lifecycle is unavailable")
        try:
            await entered()
        except BaseException:
            exited = getattr(client, "__aexit__", None)
            if callable(exited):
                try:
                    await exited(None, None, None)
                except BaseException:
                    pass
            raise
        self._client = client

    def _submit(self, operation: Awaitable[_T], timeout_seconds: float) -> _T:
        if not self._ready.wait(timeout_seconds):
            raise CandidateSessionOwnershipError("Candidate owner did not start")
        with self._state_lock:
            if self._closed:
                raise CandidateSessionOwnershipError("Candidate owner is closed")
        future = asyncio.run_coroutine_threadsafe(operation, self._loop)
        try:
            return future.result(timeout=timeout_seconds)
        except BaseException:
            future.cancel()
            raise

    def start(self, timeout_seconds: float) -> None:
        if type(timeout_seconds) not in {int, float} or timeout_seconds <= 0:
            raise ValueError("Candidate owner timeout is invalid")
        with self._state_lock:
            if self._closed or self._started:
                raise CandidateSessionOwnershipError("Candidate owner start state is invalid")
            self._started = True
            self._thread.start()
        try:
            self._submit(self._open(), float(timeout_seconds))
        except BaseException:
            self.close()
            raise

    async def _invoke(self, operation: Callable[[object], Awaitable[_T]]) -> _T:
        client = self._client
        if client is None:
            raise CandidateSessionOwnershipError("Candidate owner has no client")
        result = await operation(client)
        with self._state_lock:
            self._last_used = time.monotonic()
        return result

    def invoke(self, operation: Callable[[object], Awaitable[_T]], timeout_seconds: float) -> _T:
        with self._call_lock:
            return self._submit(self._invoke(operation), timeout_seconds)

    def idle_for(self, now: float) -> float:
        with self._state_lock:
            return max(0.0, now - self._last_used)

    def mark_running(self) -> None:
        with self._state_lock:
            if self._closed:
                raise CandidateSessionOwnershipError("Candidate owner is closed")
            self._running = True
            self._last_used = time.monotonic()

    def mark_terminal(self) -> None:
        with self._state_lock:
            self._running = False
            self._last_used = time.monotonic()

    def is_running(self) -> bool:
        with self._state_lock:
            return self._running and not self._closed

    async def _close_async(self) -> None:
        client = self._client
        self._client = None
        if client is None:
            return
        exited = getattr(client, "__aexit__", None)
        if callable(exited):
            try:
                await exited(None, None, None)
            except BaseException:
                pass

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            started = self._started
        if not started:
            if not self._loop.is_closed():
                self._loop.close()
            return
        if not self._ready.is_set():
            self._ready.wait(DELETE_TIMEOUT_SECONDS)
        if self._ready.is_set() and self._thread.is_alive():
            future = asyncio.run_coroutine_threadsafe(self._close_async(), self._loop)
            try:
                future.result(timeout=DELETE_TIMEOUT_SECONDS + 1.0)
            except BaseException:
                future.cancel()
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=DELETE_TIMEOUT_SECONDS + 1.0)
            return
        if self._thread.is_alive():
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=DELETE_TIMEOUT_SECONDS + 1.0)
        if not self._thread.is_alive() and not self._loop.is_closed():
            self._loop.close()


@dataclass(slots=True)
class _ReservedOwner:
    owner: OwnedCTMClient
    operation_task_id: str
    root_invocation_id: str


class CandidateSessionRuntimeRegistry(SessionRuntimeRegistry):
    def __init__(
        self,
        *,
        capacity: int = MAX_RETAINED_CTM_OWNERS,
        idle_seconds: float = RETAINED_OWNER_IDLE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__()
        if (
            type(capacity) is not int
            or not 1 <= capacity <= MAX_RETAINED_CTM_OWNERS
            or type(idle_seconds) not in {int, float}
            or not 1.0 <= float(idle_seconds) <= RETAINED_OWNER_IDLE_SECONDS
            or not callable(clock)
        ):
            raise ValueError("Candidate owner bounds are invalid")
        self._capacity = capacity
        self._idle_seconds = float(idle_seconds)
        self._clock = clock
        self._owners: dict[str, OwnedCTMClient] = {}
        self._reservations: dict[int, _ReservedOwner] = {}
        self._staged_by_raw: dict[str, _ReservedOwner] = {}
        self._reaper_stop = threading.Event()
        self._reaper_failures = 0
        self._reaper = threading.Thread(target=self._reaper_loop, name="candidate-ctm-owner-reaper", daemon=True)
        self._reaper.start()

    def _expired_owners_locked(self) -> list[OwnedCTMClient]:
        now = self._clock()
        expired_handles = [
            handle for handle, owner in self._owners.items()
            if not owner.is_running() and owner.idle_for(now) >= self._idle_seconds
        ]
        expired: list[OwnedCTMClient] = []
        for handle in expired_handles:
            owner = self._owners.pop(handle)
            self._sessions.pop(handle, None)
            expired.append(owner)
        return expired

    @staticmethod
    def _close_many(owners: list[OwnedCTMClient]) -> None:
        for owner in owners:
            try:
                owner.close()
            except BaseException:
                pass

    def reap_idle(self) -> int:
        with self._lock:
            owners = self._expired_owners_locked()
        self._close_many(owners)
        return len(owners)

    def _reaper_loop(self) -> None:
        while not self._reaper_stop.wait(min(5.0, self._idle_seconds / 4.0)):
            try:
                self.reap_idle()
            except BaseException:
                with self._lock:
                    self._reaper_failures += 1

    def reserve_owner(self, owner: OwnedCTMClient, *, operation_task_id: str, root_invocation_id: str) -> None:
        if not isinstance(owner, OwnedCTMClient):
            raise CandidateSessionOwnershipError("Candidate owner is invalid")
        with self._lock:
            expired = self._expired_owners_locked()
            if len(self._owners) + len(self._reservations) >= self._capacity:
                capacity_error = True
            else:
                capacity_error = False
                self._reservations[id(owner)] = _ReservedOwner(owner, operation_task_id, root_invocation_id)
        self._close_many(expired)
        if capacity_error:
            raise CandidateSessionCapacityError("Candidate owner capacity is full")

    def stage_owner(
        self,
        owner: OwnedCTMClient,
        *,
        operation_task_id: str,
        root_invocation_id: str,
        raw_upstream_session_id: str,
        process_running: bool,
    ) -> None:
        raw = _valid_http_session_id(raw_upstream_session_id)
        if raw is None:
            raise CandidateSessionOwnershipError("Candidate process session is invalid")
        with self._lock:
            reserved = self._reservations.get(id(owner))
            if (
                reserved is None
                or reserved.owner is not owner
                or reserved.operation_task_id != operation_task_id
                or reserved.root_invocation_id != root_invocation_id
                or raw in self._staged_by_raw
            ):
                raise CandidateSessionOwnershipError("Candidate owner binding is invalid")
            self._staged_by_raw[raw] = reserved
            if process_running:
                owner.mark_running()
            else:
                owner.mark_terminal()

    def discard_owner(self, owner: OwnedCTMClient) -> None:
        with self._lock:
            self._reservations.pop(id(owner), None)
            stale = [raw for raw, item in self._staged_by_raw.items() if item.owner is owner]
            for raw in stale:
                del self._staged_by_raw[raw]
        owner.close()

    def register(self, *, operation_task_id: str, root_invocation_id: str, raw_upstream_session_id: str) -> SessionRuntimeEntry:
        raw = _valid_http_session_id(raw_upstream_session_id)
        if raw is None:
            raise CandidateSessionOwnershipError("Candidate process session is invalid")
        with self._lock:
            reserved = self._staged_by_raw.pop(raw, None)
            if (
                reserved is None
                or reserved.operation_task_id != operation_task_id
                or reserved.root_invocation_id != root_invocation_id
            ):
                raise CandidateSessionOwnershipError("Candidate session owner is unavailable")
            entry = super().register(
                operation_task_id=operation_task_id,
                root_invocation_id=root_invocation_id,
                raw_upstream_session_id=raw,
            )
            self._reservations.pop(id(reserved.owner), None)
            self._owners[entry.session_handle] = reserved.owner
            return entry

    def owner_for(self, session_handle: str, operation_task_id: str) -> OwnedCTMClient:
        self.reap_idle()
        with self._lock:
            super().resolve(session_handle, operation_task_id)
            owner = self._owners.get(session_handle)
            if owner is None:
                raise CandidateSessionOwnershipError("Candidate owner is unavailable")
            return owner

    def resolve(self, session_handle: str, operation_task_id: str) -> str:
        self.owner_for(session_handle, operation_task_id)
        return super().resolve(session_handle, operation_task_id)

    def entry(self, session_handle: str) -> SessionRuntimeEntry | None:
        self.reap_idle()
        return super().entry(session_handle)

    def release(self, session_handle: str, operation_task_id: str) -> None:
        with self._lock:
            super().resolve(session_handle, operation_task_id)
            owner = self._owners.pop(session_handle, None)
            super().release(session_handle, operation_task_id)
        if owner is not None:
            owner.close()

    def release_task(self, operation_task_id: str) -> int:
        with self._lock:
            handles = [handle for handle, stored in self._sessions.items() if stored.entry.operation_task_id == operation_task_id]
            owners_by_identity: dict[int, OwnedCTMClient] = {
                id(self._owners[handle]): self._owners[handle] for handle in handles if handle in self._owners
            }
            for handle in handles:
                self._owners.pop(handle, None)
                self._sessions.pop(handle, None)
            reserved_keys = [key for key, reserved in self._reservations.items() if reserved.operation_task_id == operation_task_id]
            for key in reserved_keys:
                reserved = self._reservations.pop(key)
                owners_by_identity[id(reserved.owner)] = reserved.owner
            stale_raw = [raw for raw, reserved in self._staged_by_raw.items() if reserved.operation_task_id == operation_task_id]
            for raw in stale_raw:
                reserved = self._staged_by_raw.pop(raw)
                owners_by_identity[id(reserved.owner)] = reserved.owner
        owners = list(owners_by_identity.values())
        self._close_many(owners)
        return len(owners)

    def abandon_all(self) -> tuple[SessionRuntimeEntry, ...]:
        self._reaper_stop.set()
        with self._lock:
            owners = list(self._owners.values())
            owners.extend(item.owner for item in self._reservations.values())
            self._owners.clear()
            self._reservations.clear()
            self._staged_by_raw.clear()
            entries = super().abandon_all()
        self._close_many(owners)
        if self._reaper is not threading.current_thread():
            self._reaper.join(timeout=DELETE_TIMEOUT_SECONDS)
        return entries

    def health_facts(self) -> dict[str, int]:
        with self._lock:
            return {
                "retained_owners": len(self._owners),
                "reserved_owners": len(self._reservations),
                "owner_capacity": self._capacity,
                "owner_reaper_failures": self._reaper_failures,
            }


def _reset_catalog_state(client: object) -> None:
    raw_client = client
    for _index in range(3):
        nested = getattr(raw_client, "_client", None)
        if nested is None or nested is raw_client:
            break
        raw_client = nested
    required = (
        "_catalog_gate",
        "_catalog_started",
        "_catalog_complete",
        "_catalog_expected_cursor",
        "_catalog_seen_cursors",
        "_catalog_tool_names",
    )
    if any(not hasattr(raw_client, name) for name in required):
        raise CatalogGateError(CatalogFailure.CATALOG_UNAVAILABLE, "catalog client unavailable")
    raw_client._catalog_gate = None
    raw_client._catalog_started = False
    raw_client._catalog_complete = False
    raw_client._catalog_expected_cursor = None
    raw_client._catalog_seen_cursors.clear()
    raw_client._catalog_tool_names.clear()


async def _dispatch_on_owned_client(
    adapter: object,
    client: object,
    *,
    invocation: ToolInvocation,
    arguments_json: str,
    timeout_seconds: float,
) -> ToolAdapterResult:
    try:
        async with asyncio.timeout(timeout_seconds):
            _reset_catalog_state(client)
            observation = await adapter._catalog_for_active_client(client)
            try:
                plan = adapter.binding_provider.resolve_dispatch_plan(
                    invocation.tool_name,
                    operation_task_id=invocation.operation_task_id,
                    arguments_json=arguments_json,
                    observation=observation,
                )
            except Exception as exc:
                raise CatalogGateError(CatalogFailure.CATALOG_DRIFT, "live binding does not match the reviewed catalog") from exc
            binding = plan.binding
            if (
                invocation.tool_binding_sha256 != binding.tool_binding_sha256
                or invocation.required_grants_sha256 != binding.required_grants_sha256
                or invocation.required_grants_count != binding.required_grants_count
                or invocation.execution_target_id != binding.execution_target_id
            ):
                raise CatalogGateError(CatalogFailure.CATALOG_DRIFT, "live binding differs from the durable invocation")
            projected = parse_strict_json(
                plan.projected_arguments_json.encode("utf-8"),
                maximum_bytes=MAX_TOOL_RESULT_BYTES,
                maximum_depth=_adapter.MAX_SCHEMA_DEPTH + 8,
                maximum_nodes=MAX_TOOL_RESULT_BYTES,
                detail="projected tool arguments",
            )
            if not isinstance(projected, dict):
                raise ValueError("projected arguments are invalid")
            transformed = tuple(
                item for item in plan.wrapper.argument_projection
                if item.transform in {
                    ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_SESSION_ID,
                    ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_OUTPUT_REF,
                }
            )
            if transformed:
                resolver = getattr(adapter, "_session_resolver", None)
                if not getattr(adapter, "_enable_e4_session_tools", False) or not callable(resolver) or len(transformed) != 1:
                    raise ValueError("session runtime is unavailable")
                projection = transformed[0]
                handle = projected.get(projection.upstream_name)
                if not isinstance(handle, str):
                    raise ValueError("session handle is unavailable")
                raw_session_id = resolver(handle, invocation.operation_task_id)
                if not isinstance(raw_session_id, str) or not raw_session_id:
                    raise ValueError("session runtime is unavailable")
                projected[projection.upstream_name] = (
                    raw_session_id if projection.transform is ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_SESSION_ID
                    else f"session:{raw_session_id}:stdout"
                )
            called = await client.call_tool(plan.wrapper.upstream_tool_name, projected)
            if getattr(called, "kind", None) == "input_required":
                adapter._validate_call_result_facts(called, kind="input_required")
                value = parse_strict_json(
                    called.canonical_json.encode("utf-8"),
                    maximum_bytes=MAX_TOOL_RESULT_BYTES,
                    maximum_depth=_adapter.MAX_SCHEMA_DEPTH + 8,
                    maximum_nodes=MAX_TOOL_RESULT_BYTES,
                    detail="input-required result",
                )
                requests = value.get("inputRequests") if isinstance(value, dict) else None
                item_count = len(requests) if isinstance(requests, dict) else 0
                if item_count > _adapter.MAX_TOOL_RESULT_ITEMS or getattr(called, "upstream_session_id_sha256", None) is not None:
                    raise ValueError("input-required result facts are invalid")
                raise ToolAdapterOutcomeUnknown(
                    ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED,
                    ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED,
                    digest_kind=_adapter.ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT,
                    complete_response_sha256=called.sha256,
                    complete_response_byte_count=called.byte_count,
                    complete_response_item_count=item_count,
                    http_status_class=called.http_status_class,
                    json_rpc_id_sha256=called.json_rpc_id_sha256,
                )
            if getattr(called, "kind", None) != "tool_result":
                raise ValueError("unknown tools/call result kind")
            adapter._validate_call_result_facts(called, kind="tool_result")
            try:
                result = _adapter._normalized_result(
                    called.canonical_json,
                    profile_id=adapter._policy.profile_id,
                    tool=plan.catalog_tool,
                )
            except (
                CatalogGateError,
                _adapter.ContractValidationError,
                _adapter.JSONSchemaSchemaError,
                _adapter.JSONSchemaValidationError,
                TypeError,
                ValueError,
            ) as exc:
                fragment = adapter._fragment_facts(getattr(called, "sha256", None), getattr(called, "byte_count", None))
                raise ToolAdapterOutcomeUnknown(
                    ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
                    ToolFailureCode.RESPONSE_MALFORMED,
                    **fragment,
                ) from exc
            if called.is_error is not result.is_error:
                raise ValueError("result isError projection is inconsistent")
            return ToolAdapterResult(
                result,
                http_status_class=called.http_status_class,
                upstream_session_id_sha256=called.upstream_session_id_sha256,
                json_rpc_id_sha256=called.json_rpc_id_sha256,
            )
    except asyncio.CancelledError as exc:
        raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CANCEL_UNCONFIRMED, ToolFailureCode.PROTOCOL_ERROR) from exc
    except TimeoutError as exc:
        raise ToolAdapterOutcomeUnknown(ToolUnknownReason.RESPONSE_TIMEOUT, ToolFailureCode.PROTOCOL_ERROR) from exc
    except CatalogGateError as exc:
        raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH, ToolFailureCode.CATALOG_DRIFT) from exc
    except _client.CodingToolsClientError as exc:
        adapter._raise_client_failure(exc, effect=invocation.effect)
    except (
        _adapter.ContractValidationError,
        _adapter.JSONSchemaSchemaError,
        _adapter.JSONSchemaValidationError,
        TypeError,
        ValueError,
    ) as exc:
        raise ToolAdapterOutcomeUnknown(
            ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
            ToolFailureCode.RESPONSE_MALFORMED,
        ) from exc
    raise AssertionError("unreachable owned-client dispatch state")


def _structured_value(result: ToolResult) -> object:
    if result.structured_content_json is None:
        return None
    try:
        return json.loads(result.structured_content_json)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise CandidateSessionOwnershipError("Candidate result is invalid") from exc


def _find_raw_process_session(value: object) -> str | None:
    values: list[str] = []
    def walk(item: object) -> None:
        if isinstance(item, Mapping):
            for key, child in item.items():
                if key == "session_id" and isinstance(child, str):
                    values.append(child)
                elif key != "session_id":
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)
    if not values or len(set(values)) != 1:
        return None
    return _valid_http_session_id(values[0])


def _result_is_running(value: object) -> bool:
    states: list[str] = []
    flags: list[bool] = []
    def walk(item: object) -> None:
        if isinstance(item, Mapping):
            for key, child in item.items():
                if key == "status" and isinstance(child, str):
                    states.append(child)
                elif key == "running" and type(child) is bool:
                    flags.append(child)
                else:
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)
    return states.count("running") == 1 or flags.count(True) == 1


def _result_needs_terminal_output(value: object) -> bool:
    flags: list[bool] = []
    def walk(item: object) -> None:
        if isinstance(item, Mapping):
            for key, child in item.items():
                if key in {"truncated", "output_truncated"} and type(child) is bool:
                    flags.append(child)
                else:
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)
    return flags.count(True) >= 1


def _redact_private_session(value: object, raw_session_id: str) -> object:
    if isinstance(value, Mapping):
        return {
            str(key): _redact_private_session(child, raw_session_id)
            for key, child in value.items()
            if key not in {"session_id", "output_ref"}
        }
    if isinstance(value, list):
        return [_redact_private_session(item, raw_session_id) for item in value]
    if isinstance(value, str):
        return value.replace(raw_session_id, "[redacted]")
    return value


def redact_terminal_session_result(result: ToolResult, raw_session_id: str) -> ToolResult:
    structured = _structured_value(result)
    projected = _redact_private_session(structured, raw_session_id)
    content = tuple(
        ToolTextContent(item.text.replace(raw_session_id, "[redacted]"))
        if isinstance(item, ToolTextContent) else item
        for item in result.content
    )
    return ToolResult(
        content=content,
        is_error=result.is_error,
        structured_content_json=(
            None if structured is None
            else canonicalize_tool_json(projected, maximum_bytes=MAX_TOOL_RESULT_BYTES)
        ),
        metadata_json=None,
    )


class CandidateSessionOwningAdapterMixin:
    _candidate_session_runtime: CandidateSessionRuntimeRegistry | None = None

    def configure_e4_session_tools(self, *, enabled: bool, session_resolver: Callable[[str, str], str]) -> None:
        super().configure_e4_session_tools(enabled=enabled, session_resolver=session_resolver)
        runtime = getattr(session_resolver, "__self__", None)
        if enabled and not isinstance(runtime, CandidateSessionRuntimeRegistry):
            raise ValueError("Candidate session runtime is unavailable")
        self._candidate_session_runtime = runtime if enabled else None

    def _validate_session_dispatch(
        self,
        *,
        invocation: ToolInvocation,
        tool_name: str,
        arguments_json: str,
        timeout_seconds: float,
    ) -> None:
        if (
            not isinstance(invocation, ToolInvocation)
            or invocation.adapter_id is not ToolAdapterId.CODING_TOOLS_VPS
            or invocation.tool_name not in {"coding_exec_command", "coding_read_output", "coding_kill_session"}
            or invocation.tool_name != tool_name
            or invocation.effect not in {ToolEffect.MUTATING, ToolEffect.READ_ONLY, ToolEffect.SESSION_CONTROL}
            or type(timeout_seconds) not in {int, float}
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(float(timeout_seconds))
            or timeout_seconds <= 0
        ):
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CRASH_AFTER_DISPATCH, ToolFailureCode.INTERNAL_BOUNDED_ERROR)
        try:
            _, sha256, byte_count, item_count = tool_argument_facts(arguments_json)
        except Exception as exc:
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH, ToolFailureCode.CATALOG_DRIFT) from exc
        if (
            invocation.arguments_sha256 != sha256
            or invocation.arguments_byte_count != byte_count
            or invocation.arguments_item_count != item_count
        ):
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH, ToolFailureCode.CATALOG_DRIFT)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return
        raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CRASH_AFTER_DISPATCH, ToolFailureCode.INTERNAL_BOUNDED_ERROR)

    @staticmethod
    def _session_handle_from_arguments(arguments_json: str) -> str:
        try:
            parsed = json.loads(arguments_json)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise CandidateSessionOwnershipError("Candidate session arguments are invalid") from exc
        handle = parsed.get("session_handle") if isinstance(parsed, dict) else None
        if not isinstance(handle, str):
            raise CandidateSessionOwnershipError("Candidate session handle is invalid")
        return handle

    def _owner_registry(self) -> CandidateSessionRuntimeRegistry:
        registry = self._candidate_session_runtime
        if not isinstance(registry, CandidateSessionRuntimeRegistry):
            raise CandidateSessionOwnershipError("Candidate session registry is unavailable")
        return registry

    def _owned_dispatch(
        self,
        owner: OwnedCTMClient,
        *,
        invocation: ToolInvocation,
        arguments_json: str,
        timeout_seconds: float,
    ) -> ToolAdapterResult:
        return owner.invoke(
            lambda client: _dispatch_on_owned_client(
                self,
                client,
                invocation=invocation,
                arguments_json=arguments_json,
                timeout_seconds=timeout_seconds,
            ),
            timeout_seconds + DELETE_TIMEOUT_SECONDS + 1.0,
        )

    def _dispatch_exec_owner(self, *, invocation: ToolInvocation, arguments_json: str, timeout_seconds: float) -> ToolAdapterResult:
        registry = self._owner_registry()
        owner = OwnedCTMClient(self._client_factory, self._mode)
        try:
            registry.reserve_owner(owner, operation_task_id=invocation.operation_task_id, root_invocation_id=invocation.invocation_id)
            owner.start(timeout_seconds + DELETE_TIMEOUT_SECONDS + 1.0)
            result = self._owned_dispatch(owner, invocation=invocation, arguments_json=arguments_json, timeout_seconds=timeout_seconds)
            structured = _structured_value(result.result)
            raw_session_id = _find_raw_process_session(structured)
            process_running = _result_is_running(structured)
            if raw_session_id is not None and (process_running or _result_needs_terminal_output(structured)):
                registry.stage_owner(
                    owner,
                    operation_task_id=invocation.operation_task_id,
                    root_invocation_id=invocation.invocation_id,
                    raw_upstream_session_id=raw_session_id,
                    process_running=process_running,
                )
                return result
            registry.discard_owner(owner)
            if raw_session_id is not None:
                return ToolAdapterResult(
                    redact_terminal_session_result(result.result, raw_session_id),
                    http_status_class=result.http_status_class,
                    upstream_session_id_sha256=result.upstream_session_id_sha256,
                    json_rpc_id_sha256=result.json_rpc_id_sha256,
                )
            return result
        except CandidateSessionCapacityError as exc:
            owner.close()
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CRASH_AFTER_DISPATCH, ToolFailureCode.QUOTA_EXCEEDED) from exc
        except _client.CodingToolsClientError as exc:
            registry.discard_owner(owner)
            self._raise_client_failure(exc, effect=invocation.effect)
        except (ToolAdapterOutcomeUnknown, CatalogGateError):
            registry.discard_owner(owner)
            raise
        except (CandidateSessionOwnershipError, TimeoutError) as exc:
            registry.discard_owner(owner)
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH, ToolFailureCode.SESSION_INVALID) from exc
        except Exception as exc:
            registry.discard_owner(owner)
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CRASH_AFTER_DISPATCH, ToolFailureCode.INTERNAL_BOUNDED_ERROR) from exc
        raise AssertionError("unreachable Candidate exec state")

    def _dispatch_control_owner(self, *, invocation: ToolInvocation, arguments_json: str, timeout_seconds: float) -> ToolAdapterResult:
        try:
            registry = self._owner_registry()
            handle = self._session_handle_from_arguments(arguments_json)
            owner = registry.owner_for(handle, invocation.operation_task_id)
            return self._owned_dispatch(owner, invocation=invocation, arguments_json=arguments_json, timeout_seconds=timeout_seconds)
        except _client.CodingToolsClientError as exc:
            self._raise_client_failure(exc, effect=invocation.effect)
        except ToolAdapterOutcomeUnknown:
            raise
        except (CandidateSessionOwnershipError, TimeoutError) as exc:
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH, ToolFailureCode.SESSION_INVALID) from exc
        except Exception as exc:
            raise ToolAdapterOutcomeUnknown(ToolUnknownReason.CRASH_AFTER_DISPATCH, ToolFailureCode.INTERNAL_BOUNDED_ERROR) from exc
        raise AssertionError("unreachable Candidate control state")

    def dispatch(
        self,
        *,
        invocation: ToolInvocation,
        tool_name: str,
        arguments_json: str,
        timeout_seconds: float,
    ) -> ToolAdapterResult:
        if tool_name not in {"coding_exec_command", "coding_read_output", "coding_kill_session"}:
            return super().dispatch(
                invocation=invocation,
                tool_name=tool_name,
                arguments_json=arguments_json,
                timeout_seconds=timeout_seconds,
            )
        self._validate_session_dispatch(
            invocation=invocation,
            tool_name=tool_name,
            arguments_json=arguments_json,
            timeout_seconds=timeout_seconds,
        )
        if tool_name == "coding_exec_command":
            return self._dispatch_exec_owner(
                invocation=invocation,
                arguments_json=arguments_json,
                timeout_seconds=float(timeout_seconds),
            )
        return self._dispatch_control_owner(
            invocation=invocation,
            arguments_json=arguments_json,
            timeout_seconds=float(timeout_seconds),
        )


def install_cleanup_atexit(registry_getter: Callable[[], CandidateSessionRuntimeRegistry | None]) -> None:
    if not callable(registry_getter):
        raise ValueError("Candidate registry getter is invalid")
    def close_registry() -> None:
        try:
            registry = registry_getter()
            if registry is not None:
                registry.abandon_all()
        finally:
            _CLEANUP.close()
    atexit.register(close_registry)


__all__ = [
    "CandidateSessionOwningAdapterMixin",
    "CandidateSessionRuntimeRegistry",
    "LoopbackSessionCleanup",
    "MAX_RETAINED_CTM_OWNERS",
    "RETAINED_OWNER_IDLE_SECONDS",
    "cleanup_guarded_client_factory",
    "install_cleanup_atexit",
    "install_transport_cleanup",
    "literal_loopback_delete",
    "redact_terminal_session_result",
]
