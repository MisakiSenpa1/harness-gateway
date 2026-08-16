"""Single-worker, task-bound custody for raw Coding Tools process sessions.

Only this in-memory registry sees an upstream process-session identifier.  The
Gateway surface and SQLite records use an opaque UUID handle plus the upstream
identifier digest.  Restart therefore fails closed instead of guessing or
persisting an upstream handle.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from uuid import UUID, uuid4

from harness_gateway.core.contracts import ToolBrokerError, ToolFailureCode


MAX_UPSTREAM_PROCESS_SESSION_ID_BYTES = 1_024


@dataclass(frozen=True, slots=True)
class SessionRuntimeEntry:
    session_handle: str
    operation_task_id: str
    root_invocation_id: str
    upstream_session_id_sha256: str


@dataclass(slots=True)
class _RawSession:
    entry: SessionRuntimeEntry
    raw_upstream_session_id: str


def _canonical_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise ToolBrokerError(ToolFailureCode.SESSION_INVALID) from None
    if parsed.version != 4 or str(parsed) != value:
        raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
    return value


def _raw_session_id(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or len(value.encode("utf-8")) > MAX_UPSTREAM_PROCESS_SESSION_ID_BYTES
    ):
        raise ToolBrokerError(ToolFailureCode.RESPONSE_MALFORMED)
    return value


class SessionRuntimeRegistry:
    """Own raw process-session identifiers for exactly one Gateway worker."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, _RawSession] = {}

    def register(
        self,
        *,
        operation_task_id: str,
        root_invocation_id: str,
        raw_upstream_session_id: str,
    ) -> SessionRuntimeEntry:
        task_id = _canonical_uuid(operation_task_id, "operation_task_id")
        root_id = _canonical_uuid(root_invocation_id, "root_invocation_id")
        raw = _raw_session_id(raw_upstream_session_id)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        with self._lock:
            handle = str(uuid4())
            entry = SessionRuntimeEntry(handle, task_id, root_id, digest)
            self._sessions[handle] = _RawSession(entry, raw)
            return entry

    def resolve(self, session_handle: str, operation_task_id: str) -> str:
        handle = _canonical_uuid(session_handle, "session_handle")
        task_id = _canonical_uuid(operation_task_id, "operation_task_id")
        with self._lock:
            stored = self._sessions.get(handle)
            if stored is None or stored.entry.operation_task_id != task_id:
                raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
            return stored.raw_upstream_session_id

    def entry(self, session_handle: str) -> SessionRuntimeEntry | None:
        handle = _canonical_uuid(session_handle, "session_handle")
        with self._lock:
            stored = self._sessions.get(handle)
            return None if stored is None else stored.entry

    def release(self, session_handle: str, operation_task_id: str) -> None:
        handle = _canonical_uuid(session_handle, "session_handle")
        task_id = _canonical_uuid(operation_task_id, "operation_task_id")
        with self._lock:
            stored = self._sessions.get(handle)
            if stored is None or stored.entry.operation_task_id != task_id:
                raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
            del self._sessions[handle]

    def abandon_all(self) -> tuple[SessionRuntimeEntry, ...]:
        with self._lock:
            entries = tuple(item.entry for item in self._sessions.values())
            self._sessions.clear()
            return tuple(sorted(entries, key=lambda item: item.session_handle))


__all__ = [
    "MAX_UPSTREAM_PROCESS_SESSION_ID_BYTES",
    "SessionRuntimeEntry",
    "SessionRuntimeRegistry",
]
