"""Sealed deployment-only ChatGPT Web handoff provisioner.

This module is deliberately outside the Gateway runtime.  It performs only
the finite deployment sequence required to bind one isolated worktree to one
E4 task:

``prepare worktree -> consume one create grant -> issue bootstrap lease ->
activate task -> restrict to runtime lease -> write sealed binding``.

The helper never generates authority evidence, reads a secret, configures a
Coding Tools server, changes a default CWD, starts a Gateway, or calls an MCP
endpoint.  The caller supplies opaque, already signed authority presentations
through one-shot file descriptors or paths.  They are verified by an injected
trusted-provider context and are never written to the helper state or output.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from uuid import NAMESPACE_URL, UUID, uuid5

from harness_gateway.authority import AuthorityEvaluation, AuthorityService
from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityBinding,
    AuthorityReceipt,
    AuthorityResourceKind,
    GatewayLocalWriteKind,
    GatewayLocalWriteReceipt,
    GatewayLocalWriteRequest,
    ProjectAuthorityBinding,
    TaskCapability,
    TaskCapabilityGrant,
    TaskStatus,
    ToolAuthorizationBlock,
    ValidationError,
    compute_gateway_local_write_request_sha256,
    execution_target_resource_sha256,
    operation_task_resource_sha256,
    task_capability_grant_facts,
    tool_argument_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.storage import SQLiteStorage

import handoff_binding


PLAN_SCHEMA_VERSION = 1
STATE_SCHEMA_VERSION = 1
MAX_JSON_BYTES = 64 * 1024
MAX_PRESENTATION_BYTES = 64 * 1024
FIXED_PROJECT_ID = "harness-gateway-e5-isolated"
FIXED_EXECUTION_TARGET_ID = "coding-tools-vps"
FIXED_BACKEND_ENDPOINT = "http://127.0.0.1:28668/mcp"
FIXED_BACKEND_MODE = "harness_backend_mode"
FIXED_SERVER_NAME = "coding-tools-mcp"
FIXED_SERVER_VERSION = "0.2.2"
FIXED_PROTOCOL_VERSION = "2025-11-25"
FIXED_PUBLIC_TOOL_COUNT = 21
FIXED_WORKTREE_PARENT = (
    "/srv/chatgpt-mcp-workspace/harness-gateway-infra/worktrees"
)
FIXED_BARE_REPOSITORY = (
    "/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git"
)
FIXED_BRANCH = "task/chatgpt-self-iteration-handoff"
FIXED_REMOTE_NAME = "origin"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_TOKEN = re.compile(r"[a-z0-9][a-z0-9._:-]*\Z")
_CANDIDATE = re.compile(r"candidate-final-([0-9a-f]{7,40})\Z")
_FACTORY = re.compile(
    r"[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*\Z"
)


class ProvisionError(RuntimeError):
    """The deployment-only provisioner rejected a sealed input or state."""


def _canonical_json(value: object) -> bytes:
    """Return one newline-terminated canonical JSON document."""

    try:
        return (
            json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ProvisionError("canonical JSON encoding failed") from exc


def _reject_duplicate_keys(pairs: list[tuple[object, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in result:
            raise ProvisionError("JSON object has duplicate or invalid keys")
        result[key] = value
    return result


def _read_canonical_json(path: Path, *, label: str) -> dict[str, object]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ProvisionError(f"{label} is unavailable") from exc
    if not 1 <= len(raw) <= MAX_JSON_BYTES:
        raise ProvisionError(f"{label} has an invalid byte length")
    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ProvisionError) as exc:
        raise ProvisionError(f"{label} is malformed") from exc
    if not isinstance(value, dict) or raw != _canonical_json(value):
        raise ProvisionError(f"{label} is not canonical JSON")
    return value


def _write_atomic_json(path: Path, value: Mapping[str, object]) -> None:
    """Atomically replace a non-secret canonical state/binding document."""

    raw = _canonical_json(dict(value))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno()
            )
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_new_json(path: Path, value: Mapping[str, object]) -> None:
    """Write exactly once; a sealed binding must never be silently replaced."""

    raw = _canonical_json(dict(value))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise ProvisionError("sealed output already exists") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require_sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ProvisionError(f"{field} must be a lowercase SHA-256")
    return value


def _require_commit(value: object, field: str) -> str:
    if not isinstance(value, str) or _COMMIT.fullmatch(value) is None:
        raise ProvisionError(f"{field} must be a lowercase full commit SHA")
    return value


def _require_token(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value.encode("utf-8")) > 256
        or _TOKEN.fullmatch(value) is None
    ):
        raise ProvisionError(f"{field} is not a bounded token")
    return value


def _require_text(value: object, field: str, *, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ProvisionError(f"{field} must be nonempty NUL-free text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ProvisionError(f"{field} must be UTF-8") from exc
    if len(encoded) > maximum:
        raise ProvisionError(f"{field} exceeds its byte bound")
    return value


def _require_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ProvisionError(f"{field} must be a canonical UUID")
    try:
        parsed = UUID(value)
    except (TypeError, ValueError) as exc:
        raise ProvisionError(f"{field} must be a canonical UUID") from exc
    if str(parsed) != value:
        raise ProvisionError(f"{field} must be a canonical UUID")
    return value


def _host_absolute_path(value: object, field: str) -> str:
    text = _require_text(value, field)
    if not Path(text).is_absolute():
        raise ProvisionError(f"{field} must be an absolute host path")
    return text


def _canonical_uuid(domain: str) -> str:
    return str(uuid5(NAMESPACE_URL, domain))


@dataclass(frozen=True, slots=True)
class HandoffPlan:
    """Closed, non-secret deployment inputs for one final candidate."""

    candidate_id: str
    gateway_source_commit: str
    backend_source_commit: str
    backend_endpoint: str
    backend_mode: str
    backend_workspace_path: str
    backend_workspace_root: str
    catalog_lock_sha256: str
    catalog_sha256: str
    policy_sha256: str
    execution_target_id: str
    gateway_project_id: str
    workspace_root_id: str
    workspace_root: str
    worktree_branch: str
    worktree_commit: str
    source_bare_repository: str
    remote_name: str
    expected_push_ref: str
    server_name: str
    server_version: str
    protocol_version: str
    public_tool_count: int
    plan_sha256: str

    @classmethod
    def load(cls, path: Path) -> "HandoffPlan":
        value = _read_canonical_json(path, label="handoff plan")
        expected = {
            "backend_endpoint",
            "backend_mode",
            "backend_source_commit",
            "backend_workspace_path",
            "backend_workspace_root",
            "candidate_id",
            "catalog_lock_sha256",
            "catalog_sha256",
            "execution_target_id",
            "gateway_project_id",
            "gateway_source_commit",
            "policy_sha256",
            "protocol_version",
            "public_tool_count",
            "remote_name",
            "schema_version",
            "server_name",
            "server_version",
            "source_bare_repository",
            "expected_push_ref",
            "workspace_root",
            "workspace_root_id",
            "worktree_branch",
            "worktree_commit",
        }
        if set(value) != expected or value.get("schema_version") != PLAN_SCHEMA_VERSION:
            raise ProvisionError("handoff plan member set differs")
        candidate_id = _require_text(value["candidate_id"], "candidate_id", maximum=64)
        candidate_match = _CANDIDATE.fullmatch(candidate_id)
        if candidate_match is None:
            raise ProvisionError("candidate_id is not a final candidate identifier")
        gateway_source_commit = _require_commit(
            value["gateway_source_commit"], "gateway_source_commit"
        )
        if not gateway_source_commit.startswith(candidate_match.group(1)):
            raise ProvisionError("candidate_id does not bind the Gateway source")
        worktree_commit = _require_commit(value["worktree_commit"], "worktree_commit")
        if worktree_commit != gateway_source_commit:
            raise ProvisionError("worktree_commit differs from Gateway source")
        backend_endpoint = _require_text(value["backend_endpoint"], "backend_endpoint")
        backend_mode = _require_token(value["backend_mode"], "backend_mode")
        backend_workspace_path = _require_text(
            value["backend_workspace_path"], "backend_workspace_path", maximum=16
        )
        backend_workspace_root = _host_absolute_path(
            value["backend_workspace_root"], "backend_workspace_root"
        )
        workspace_root = _host_absolute_path(value["workspace_root"], "workspace_root")
        if backend_workspace_root != workspace_root or backend_workspace_path != ".":
            raise ProvisionError("backend workspace must exactly bind the task root")
        worktree_branch = _require_text(value["worktree_branch"], "worktree_branch", maximum=255)
        if worktree_branch != FIXED_BRANCH:
            raise ProvisionError("worktree branch differs from the sealed handoff branch")
        expected_push_ref = _require_text(
            value["expected_push_ref"], "expected_push_ref", maximum=300
        )
        if expected_push_ref != f"refs/heads/{worktree_branch}":
            raise ProvisionError("expected_push_ref differs from handoff branch")
        remote_name = _require_token(value["remote_name"], "remote_name")
        if remote_name != FIXED_REMOTE_NAME:
            raise ProvisionError("remote name differs from sealed origin")
        if type(value["public_tool_count"]) is not int or value["public_tool_count"] < 1:
            raise ProvisionError("public_tool_count is invalid")
        return cls(
            candidate_id=candidate_id,
            gateway_source_commit=gateway_source_commit,
            backend_source_commit=_require_commit(
                value["backend_source_commit"], "backend_source_commit"
            ),
            backend_endpoint=backend_endpoint,
            backend_mode=backend_mode,
            backend_workspace_path=backend_workspace_path,
            backend_workspace_root=backend_workspace_root,
            catalog_lock_sha256=_require_sha256(
                value["catalog_lock_sha256"], "catalog_lock_sha256"
            ),
            catalog_sha256=_require_sha256(value["catalog_sha256"], "catalog_sha256"),
            policy_sha256=_require_sha256(value["policy_sha256"], "policy_sha256"),
            execution_target_id=_require_token(
                value["execution_target_id"], "execution_target_id"
            ),
            gateway_project_id=_require_text(
                value["gateway_project_id"], "gateway_project_id", maximum=256
            ),
            workspace_root_id=_require_token(
                value["workspace_root_id"], "workspace_root_id"
            ),
            workspace_root=workspace_root,
            worktree_branch=worktree_branch,
            worktree_commit=worktree_commit,
            source_bare_repository=_host_absolute_path(
                value["source_bare_repository"], "source_bare_repository"
            ),
            remote_name=remote_name,
            expected_push_ref=expected_push_ref,
            server_name=_require_text(value["server_name"], "server_name", maximum=128),
            server_version=_require_text(value["server_version"], "server_version", maximum=64),
            protocol_version=_require_text(
                value["protocol_version"], "protocol_version", maximum=64
            ),
            public_tool_count=value["public_tool_count"],
            plan_sha256=_sha256(_canonical_json(value)),
        )

    def assert_final_deployment_target(self) -> None:
        """Reject every CLI use outside the one final isolated VPS layout."""

        if os.name != "posix":
            raise ProvisionError("handoff deployment requires the isolated VPS host")
        if self.gateway_project_id != FIXED_PROJECT_ID:
            raise ProvisionError("Gateway project differs from final isolated project")
        if self.execution_target_id != FIXED_EXECUTION_TARGET_ID:
            raise ProvisionError("execution target differs from final backend")
        if self.backend_endpoint != FIXED_BACKEND_ENDPOINT:
            raise ProvisionError("backend endpoint differs from final loopback route")
        if self.backend_mode != FIXED_BACKEND_MODE:
            raise ProvisionError("backend mode differs from Harness Backend Mode")
        if self.server_name != FIXED_SERVER_NAME or self.server_version != FIXED_SERVER_VERSION:
            raise ProvisionError("backend server identity differs")
        if self.protocol_version != FIXED_PROTOCOL_VERSION:
            raise ProvisionError("backend protocol differs")
        if self.public_tool_count != FIXED_PUBLIC_TOOL_COUNT:
            raise ProvisionError("public tool count differs")
        if self.source_bare_repository != FIXED_BARE_REPOSITORY:
            raise ProvisionError("source repository differs from isolated Harness repository")
        expected_prefix = FIXED_WORKTREE_PARENT + "/chatgpt-self-iteration-"
        if not self.workspace_root.startswith(expected_prefix):
            raise ProvisionError("workspace root differs from final isolated worktree")
        suffix = self.workspace_root.removeprefix(expected_prefix)
        candidate_suffix = self.candidate_id.removeprefix("candidate-final-")
        if not suffix or not self.gateway_source_commit.startswith(suffix):
            raise ProvisionError("worktree path does not bind the final source")
        if suffix != candidate_suffix:
            raise ProvisionError("worktree and candidate identifiers differ")


@dataclass(frozen=True, slots=True)
class ProvisioningContext:
    """Structural deployment dependency supplied by an existing runtime owner.

    The object intentionally holds no serialized key material.  A deployment
    adapter creates it from the already configured trusted authority and
    principal-binding components.  This helper only calls those components.
    """

    authority_provider: object
    trusted_clock: Callable[[], str]
    project_binding: ProjectAuthorityBinding
    binding_for_task: Callable[[str], AuthorityBinding]


def _coerce_context(value: object) -> ProvisioningContext:
    context = ProvisioningContext(
        authority_provider=getattr(value, "authority_provider", None),
        trusted_clock=getattr(value, "trusted_clock", None),
        project_binding=getattr(value, "project_binding", None),
        binding_for_task=getattr(value, "binding_for_task", None),
    )
    if not callable(context.trusted_clock):
        raise ProvisionError("runtime context has no trusted clock")
    if not isinstance(context.project_binding, ProjectAuthorityBinding):
        raise ProvisionError("runtime context has no project authority binding")
    if not callable(context.binding_for_task):
        raise ProvisionError("runtime context has no task binding resolver")
    if not callable(getattr(context.authority_provider, "present", None)):
        raise ProvisionError("runtime context has no trusted authority provider")
    return context


def load_runtime_context(factory_spec: str) -> ProvisioningContext:
    """Load a deployment-owned zero-argument context factory, never a key."""

    if _FACTORY.fullmatch(factory_spec) is None:
        raise ProvisionError("runtime context factory spelling is invalid")
    module_name, separator, attribute = factory_spec.partition(":")
    if not separator:
        raise ProvisionError("runtime context factory spelling is invalid")
    try:
        factory = getattr(importlib.import_module(module_name), attribute)
    except (ImportError, AttributeError) as exc:
        raise ProvisionError("runtime context factory is unavailable") from exc
    if not callable(factory):
        raise ProvisionError("runtime context factory is not callable")
    try:
        return _coerce_context(factory())
    except ProvisionError:
        raise
    except Exception as exc:
        raise ProvisionError("runtime context factory failed") from exc


_STATE_FIELDS = frozenset(
    {
        "activation_receipt_sha256",
        "activation_request_sha256",
        "binding_sha256",
        "bootstrap_grants_count",
        "bootstrap_grants_sha256",
        "bootstrap_lease_sha256",
        "bootstrap_receipt_sha256",
        "bootstrap_transition_sha256",
        "phase",
        "plan_sha256",
        "runtime_grants_count",
        "runtime_grants_sha256",
        "runtime_lease_sha256",
        "runtime_receipt_sha256",
        "runtime_transition_sha256",
        "state_schema_version",
        "task_id",
        "task_version",
        "task_create_grant_sha256",
        "task_create_receipt_sha256",
        "task_create_request_sha256",
        "worktree_branch",
        "worktree_commit",
        "workspace_root",
    }
)
_PHASE_ORDER = {
    "worktree_prepared": 0,
    "task_created": 1,
    "bootstrap_issued": 2,
    "task_active": 3,
    "runtime_restricted": 4,
}


def _new_state(plan: HandoffPlan) -> dict[str, object]:
    state: dict[str, object] = {key: None for key in _STATE_FIELDS}
    state.update(
        {
            "state_schema_version": STATE_SCHEMA_VERSION,
            "phase": "worktree_prepared",
            "plan_sha256": plan.plan_sha256,
            "workspace_root": plan.workspace_root,
            "worktree_branch": plan.worktree_branch,
            "worktree_commit": plan.worktree_commit,
        }
    )
    return state


def _read_state(path: Path, plan: HandoffPlan) -> dict[str, object]:
    state = _read_canonical_json(path, label="handoff provision state")
    if set(state) != _STATE_FIELDS:
        raise ProvisionError("handoff provision state member set differs")
    if state.get("state_schema_version") != STATE_SCHEMA_VERSION:
        raise ProvisionError("handoff provision state schema differs")
    if state.get("plan_sha256") != plan.plan_sha256:
        raise ProvisionError("handoff provision state binds another plan")
    if state.get("phase") not in _PHASE_ORDER:
        raise ProvisionError("handoff provision state phase is invalid")
    for field, expected in (
        ("workspace_root", plan.workspace_root),
        ("worktree_branch", plan.worktree_branch),
        ("worktree_commit", plan.worktree_commit),
    ):
        if state.get(field) != expected:
            raise ProvisionError("handoff provision state has a worktree conflict")
    task_id = state.get("task_id")
    if task_id is not None:
        _require_uuid(task_id, "task_id")
    task_version = state.get("task_version")
    if task_version is not None and (type(task_version) is not int or task_version < 0):
        raise ProvisionError("task_version is invalid")
    for field in _STATE_FIELDS:
        if field.endswith("sha256") and state[field] is not None:
            _require_sha256(state[field], field)
    for field, expected in (
        ("bootstrap_grants_count", 9),
        ("runtime_grants_count", 8),
    ):
        observed = state[field]
        if observed is not None and observed != expected:
            raise ProvisionError(f"{field} is invalid")
    return state


def _state_phase(state: Mapping[str, object]) -> int:
    return _PHASE_ORDER[str(state["phase"])]


def _advance_state(
    path: Path, plan: HandoffPlan, state: Mapping[str, object], phase: str, **updates: object
) -> dict[str, object]:
    if phase not in _PHASE_ORDER or _PHASE_ORDER[phase] < _state_phase(state):
        raise ProvisionError("handoff provision state cannot move backwards")
    next_state = dict(state)
    next_state.update(updates)
    next_state["phase"] = phase
    _read_state_from_value(next_state, plan)
    _write_atomic_json(path, next_state)
    return next_state


def _read_state_from_value(value: Mapping[str, object], plan: HandoffPlan) -> None:
    """Validate an in-memory state through the same closed shape as disk."""

    if set(value) != _STATE_FIELDS:
        raise ProvisionError("handoff provision state member set differs")
    if value.get("state_schema_version") != STATE_SCHEMA_VERSION:
        raise ProvisionError("handoff provision state schema differs")
    if value.get("plan_sha256") != plan.plan_sha256:
        raise ProvisionError("handoff provision state binds another plan")
    if value.get("phase") not in _PHASE_ORDER:
        raise ProvisionError("handoff provision state phase is invalid")
    for field, expected in (
        ("workspace_root", plan.workspace_root),
        ("worktree_branch", plan.worktree_branch),
        ("worktree_commit", plan.worktree_commit),
    ):
        if value.get(field) != expected:
            raise ProvisionError("handoff provision state has a worktree conflict")
    for field in _STATE_FIELDS:
        if field.endswith("sha256") and value[field] is not None:
            _require_sha256(value[field], field)
    if value["task_id"] is not None:
        _require_uuid(value["task_id"], "task_id")
    if value["task_version"] is not None and (
        type(value["task_version"]) is not int or value["task_version"] < 0
    ):
        raise ProvisionError("task_version is invalid")
    for field, expected in (
        ("bootstrap_grants_count", 9),
        ("runtime_grants_count", 8),
    ):
        observed = value[field]
        if observed is not None and observed != expected:
            raise ProvisionError(f"{field} is invalid")


def _read_opaque_presentation(path: Path) -> bytes:
    """Read an opaque authority presentation without parsing or retaining it."""

    try:
        value = path.read_bytes()
    except OSError as exc:
        raise ProvisionError("authority presentation is unavailable") from exc
    if not 1 <= len(value) <= MAX_PRESENTATION_BYTES:
        raise ProvisionError("authority presentation has invalid byte length")
    return value


def _run_git(*arguments: str, git_dir: Path | None = None, cwd: Path | None = None) -> str:
    command = ["git"]
    if git_dir is not None:
        command.extend(("--git-dir", str(git_dir)))
    if cwd is not None:
        command.extend(("-C", str(cwd)))
    command.extend(arguments)
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProvisionError("Git worktree operation is unavailable") from exc
    if completed.returncode != 0 or len(completed.stdout) > MAX_JSON_BYTES:
        raise ProvisionError("Git worktree operation failed")
    try:
        return completed.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ProvisionError("Git worktree operation returned malformed text") from exc


def _verify_worktree(plan: HandoffPlan) -> None:
    worktree = Path(plan.workspace_root)
    if not worktree.is_dir():
        raise ProvisionError("handoff worktree is unavailable")
    if worktree.resolve() != worktree:
        raise ProvisionError("handoff worktree resolves to a different path")
    if _run_git("status", "--porcelain=v1", cwd=worktree):
        raise ProvisionError("handoff worktree is not clean")
    if _run_git("branch", "--show-current", cwd=worktree) != plan.worktree_branch:
        raise ProvisionError("handoff worktree branch differs")
    if _run_git("rev-parse", "HEAD", cwd=worktree) != plan.worktree_commit:
        raise ProvisionError("handoff worktree commit differs")
    # Deliberately do not retain or print this URL: an independently broken Git
    # configuration might contain credential material.
    if not _run_git("remote", "get-url", "--push", plan.remote_name, cwd=worktree):
        raise ProvisionError("handoff worktree push remote is unavailable")


def _prepare_worktree(plan: HandoffPlan) -> None:
    worktree = Path(plan.workspace_root)
    repository = Path(plan.source_bare_repository)
    if not repository.is_dir():
        raise ProvisionError("sealed source repository is unavailable")
    parent = worktree.parent
    if not parent.is_dir() or parent.resolve() != parent:
        raise ProvisionError("handoff worktree parent is unavailable")
    if worktree.exists():
        _verify_worktree(plan)
        return
    _run_git("cat-file", "-e", f"{plan.worktree_commit}^{{commit}}", git_dir=repository)
    # The original bootstrap accepted only an absent task branch because
    # publication happened after Candidate verification. Self-iteration closes
    # the loop in the opposite order: the reviewed commit is published first
    # and Candidate materialization consumes that exact immutable input. A
    # pre-existing ref is therefore accepted only when it already equals the
    # sealed full commit; this helper still never creates, moves, or rewrites
    # the bare ref. ``show-ref`` exit 1 remains the valid bootstrap state.
    try:
        exists = subprocess.run(
            ["git", "--git-dir", str(repository), "show-ref", "--verify", "--quiet", plan.expected_push_ref],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProvisionError("Git branch preflight failed") from exc
    if exists.returncode == 0:
        if (
            _run_git("rev-parse", plan.expected_push_ref, git_dir=repository)
            != plan.worktree_commit
        ):
            raise ProvisionError("published handoff branch differs from sealed commit")
    elif exists.returncode != 1:
        raise ProvisionError("Git branch preflight failed")
    # The isolated executor may read immutable bare objects while confinement
    # prevents writes to the bare repository's linked-worktree administration.
    # A standalone checkout preserves the exact clean branch/HEAD/origin
    # contract while keeping every mutable .git entry below the task root.
    _run_git(
        "clone",
        "--no-checkout",
        "--origin",
        plan.remote_name,
        str(repository),
        str(worktree),
    )
    _run_git(
        "checkout",
        "-b",
        plan.worktree_branch,
        plan.worktree_commit,
        cwd=worktree,
    )
    _verify_worktree(plan)


def _project_context_matches(plan: HandoffPlan, context: ProvisioningContext) -> None:
    binding = context.project_binding
    if (
        binding.project_id != plan.gateway_project_id
        or binding.execution_target_id != plan.execution_target_id
        or binding.workspace_root_sha256
        != workspace_root_resource_sha256(plan.workspace_root)
    ):
        raise ProvisionError("runtime project binding differs from sealed handoff")


def _task_context_matches(
    plan: HandoffPlan, context: ProvisioningContext, task_id: str
) -> AuthorityBinding:
    binding = context.binding_for_task(task_id)
    if not isinstance(binding, AuthorityBinding):
        raise ProvisionError("runtime task binding resolver returned no authority binding")
    project = context.project_binding
    if (
        binding.operation_task_id != task_id
        or binding.project_id != project.project_id
        or binding.stable_principal_binding_id
        != project.stable_principal_binding_id
        or binding.principal_binding_hmac_key_id
        != project.principal_binding_hmac_key_id
        or binding.execution_target_id != plan.execution_target_id
        or binding.workspace_root_sha256 != project.workspace_root_sha256
    ):
        raise ProvisionError("runtime task binding differs from sealed handoff")
    # The trusted resolver returns a task-scoped ingress binding.  Its HMAC is
    # intentionally in a different domain from the project-scoped create-grant
    # binding and includes ``operation_task_id``, so equality is neither
    # expected nor a valid project-continuity check.
    return binding


def _runtime_grants(task_id: str, plan: HandoffPlan) -> tuple[TaskCapabilityGrant, ...]:
    task_digest = operation_task_resource_sha256(task_id)
    target_digest = execution_target_resource_sha256(plan.execution_target_id)
    root_digest = workspace_root_resource_sha256(plan.workspace_root)
    grants = {
        TaskCapabilityGrant(
            TaskCapability.TASK_READ,
            AuthorityResourceKind.OPERATION_TASK,
            task_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.WORKSPACE_READ,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.WORKSPACE_WRITE,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.GIT_READ,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_EXEC,
            AuthorityResourceKind.EXECUTION_TARGET,
            target_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_EXEC,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_SESSION,
            AuthorityResourceKind.EXECUTION_TARGET,
            target_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_SESSION,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
    }
    canonical, _, _, count = task_capability_grant_facts(
        sorted(
            grants,
            key=lambda grant: (
                grant.capability.value,
                grant.resource_kind.value,
                grant.resource_identity_digest,
            ),
        ),
        require_nonempty=True,
    )
    if count != 8:
        raise ProvisionError("runtime grant set differs from the sealed E4 set")
    return canonical


def _bootstrap_grants(
    runtime: tuple[TaskCapabilityGrant, ...], task_id: str
) -> tuple[TaskCapabilityGrant, ...]:
    values = set(runtime)
    values.add(
        TaskCapabilityGrant(
            TaskCapability.TASK_WRITE,
            AuthorityResourceKind.OPERATION_TASK,
            operation_task_resource_sha256(task_id),
        )
    )
    canonical, _, _, count = task_capability_grant_facts(
        sorted(
            values,
            key=lambda grant: (
                grant.capability.value,
                grant.resource_kind.value,
                grant.resource_identity_digest,
            ),
        ),
        require_nonempty=True,
    )
    if count != 9:
        raise ProvisionError("bootstrap grant set differs from the sealed E4 set")
    return canonical


def _create_request(plan: HandoffPlan, binding: ProjectAuthorityBinding) -> GatewayLocalWriteRequest:
    invocation_id = _canonical_uuid(
        "harness.gateway.final-handoff.task-create.v1:" + plan.plan_sha256
    )
    arguments = {
        "objective": (
            "Provide a clean, authority-bound Harness Gateway worktree for "
            "ChatGPT Web self-iteration."
        ),
        "title": "ChatGPT Web self-iteration handoff",
        "workspace_root_id": plan.workspace_root_id,
    }
    _, arguments_sha256, byte_count, item_count = tool_argument_facts(
        _canonical_json(arguments)[:-1].decode("utf-8")
    )
    values: dict[str, object] = {
        "local_write_invocation_id": invocation_id,
        "kind": GatewayLocalWriteKind.TASK_CREATE,
        "project_binding": binding,
        "task_binding": None,
        "arguments_sha256": arguments_sha256,
        "arguments_byte_count": byte_count,
        "arguments_item_count": item_count,
        "expected_task_version": None,
        "target_status": None,
        "parent_task_id": None,
        "parent_expected_version": None,
    }
    return GatewayLocalWriteRequest(
        **values,
        request_sha256=compute_gateway_local_write_request_sha256(**values),  # type: ignore[arg-type]
    )


def _activation_request(task_binding: AuthorityBinding, task_version: int) -> GatewayLocalWriteRequest:
    invocation_id = _canonical_uuid(
        "harness.gateway.final-handoff.task-activate.v1:" + task_binding.operation_task_id
    )
    arguments = {"target_status": TaskStatus.ACTIVE.value}
    _, arguments_sha256, byte_count, item_count = tool_argument_facts(
        _canonical_json(arguments)[:-1].decode("utf-8")
    )
    values: dict[str, object] = {
        "local_write_invocation_id": invocation_id,
        "kind": GatewayLocalWriteKind.TASK_TRANSITION,
        "project_binding": None,
        "task_binding": task_binding,
        "arguments_sha256": arguments_sha256,
        "arguments_byte_count": byte_count,
        "arguments_item_count": item_count,
        "expected_task_version": task_version,
        "target_status": TaskStatus.ACTIVE,
        "parent_task_id": None,
        "parent_expected_version": None,
    }
    return GatewayLocalWriteRequest(
        **values,
        request_sha256=compute_gateway_local_write_request_sha256(**values),  # type: ignore[arg-type]
    )


def _receipt_matches(
    receipt: AuthorityReceipt,
    *,
    action: AuthorityAction,
    binding: AuthorityBinding,
    prior: tuple[TaskCapabilityGrant, ...],
    result: tuple[TaskCapabilityGrant, ...],
) -> None:
    if (
        receipt.action is not action
        or receipt.binding != binding
        or receipt.prior_selected_grants != prior
        or receipt.result_selected_grants != result
        or receipt.result_effective_grants != result
        or receipt.proposed_grants != result
    ):
        raise ProvisionError("authority receipt differs from sealed lease transition")


class HandoffProvisioner:
    """Recovery-safe staged E4 task/worktree provisioning helper."""

    def __init__(
        self,
        *,
        plan: HandoffPlan,
        state_path: Path,
        database_path: Path,
        context: ProvisioningContext | None,
    ) -> None:
        self.plan = plan
        self.state_path = state_path
        self.database_path = database_path
        self.context = context

    def _state(self) -> dict[str, object]:
        return _read_state(self.state_path, self.plan)

    def _require_context(self) -> ProvisioningContext:
        if self.context is None:
            raise ProvisionError("runtime authority context is required")
        _project_context_matches(self.plan, self.context)
        return self.context

    def prepare_worktree(self) -> Mapping[str, object]:
        if self.state_path.exists():
            state = self._state()
            _verify_worktree(self.plan)
            return self._safe_result(state)
        _prepare_worktree(self.plan)
        state = _new_state(self.plan)
        _write_atomic_json(self.state_path, state)
        return self._safe_result(state)

    def create_task(self, presentation_path: Path) -> Mapping[str, object]:
        state = self._state()
        if _state_phase(state) >= _PHASE_ORDER["task_created"]:
            self._verify_created_task(state)
            return self._safe_result(state)
        _verify_worktree(self.plan)
        context = self._require_context()
        request = _create_request(self.plan, context.project_binding)
        presentation = _read_opaque_presentation(presentation_path)
        try:
            with SQLiteStorage(self.database_path) as storage:
                authority = AuthorityService(
                    storage,
                    clock=context.trusted_clock,
                    authority_provider=context.authority_provider,
                    project_id=self.plan.gateway_project_id,
                    principal_binding_resolver=context.binding_for_task,
                )
                grant = authority.issue_project_task_create_grant(presentation)
                if (
                    grant.binding != context.project_binding
                    or grant.create_invocation_id != request.local_write_invocation_id
                    or grant.create_request_sha256 != request.request_sha256
                ):
                    raise ProvisionError("create grant differs from sealed task request")
                receipt = storage.create_task_with_gateway_receipt(
                    request,
                    workspace_root_id=self.plan.workspace_root_id,
                    workspace_root=self.plan.workspace_root,
                    title="ChatGPT Web self-iteration handoff",
                    objective=(
                        "Provide a clean, authority-bound Harness Gateway worktree for "
                        "ChatGPT Web self-iteration."
                    ),
                    actor=f"deployment:{self.plan.candidate_id}",
                    trace_id=request.local_write_invocation_id,
                    trusted_clock=context.trusted_clock,
                )
                if not isinstance(receipt, GatewayLocalWriteReceipt):
                    raise ProvisionError("task creation was not accepted")
                if (
                    receipt.result.task_status is not TaskStatus.CREATED
                    or receipt.result.task_version != 0
                ):
                    raise ProvisionError("task creation receipt differs from sealed state")
                task = storage.get_task(receipt.result.task_id)
                if (
                    task.workspace_root != self.plan.workspace_root
                    or task.status is not TaskStatus.CREATED
                    or task.version != 0
                ):
                    raise ProvisionError("created task differs from sealed worktree")
                _task_context_matches(self.plan, context, task.task_id)
        except ProvisionError:
            raise
        except Exception as exc:
            raise ProvisionError("task creation transaction failed") from exc
        state = _advance_state(
            self.state_path,
            self.plan,
            state,
            "task_created",
            task_id=task.task_id,
            task_version=0,
            task_create_request_sha256=request.request_sha256,
            task_create_grant_sha256=grant.grant_sha256,
            task_create_receipt_sha256=receipt.receipt_sha256,
        )
        return self._safe_result(state)

    def issue_bootstrap_lease(
        self, presentation_path: Path, requested_expires_at: str
    ) -> Mapping[str, object]:
        state = self._state()
        if _state_phase(state) >= _PHASE_ORDER["bootstrap_issued"]:
            return self._safe_result(state)
        context = self._require_context()
        task_id = self._state_task_id(state)
        binding = _task_context_matches(self.plan, context, task_id)
        runtime = _runtime_grants(task_id, self.plan)
        bootstrap = _bootstrap_grants(runtime, task_id)
        presentation = _read_opaque_presentation(presentation_path)
        try:
            with SQLiteStorage(self.database_path) as storage:
                authority = AuthorityService(
                    storage,
                    clock=context.trusted_clock,
                    authority_provider=context.authority_provider,
                    project_id=self.plan.gateway_project_id,
                    principal_binding_resolver=context.binding_for_task,
                )
                result = authority.apply_authority_change(
                    presentation,
                    requested_lease_expires_at=requested_expires_at,
                    actor=f"deployment:{self.plan.candidate_id}",
                    trace_id=_canonical_uuid(
                        "harness.gateway.final-handoff.bootstrap.v1:" + task_id
                    ),
                )
                if not isinstance(result, AuthorityReceipt):
                    raise ProvisionError("bootstrap authority was not accepted")
                _receipt_matches(
                    result,
                    action=AuthorityAction.ISSUE,
                    binding=binding,
                    prior=(),
                    result=bootstrap,
                )
                current = storage.read_current_task_authority(binding)
                if (
                    current is None
                    or current[0].lease_sha256 != result.result_selected_lease_sha256
                    or current[1].head_transition_id != result.authority_transition_id
                ):
                    raise ProvisionError("bootstrap authority head differs from receipt")
                transition_sha256 = current[1].head_transition_sha256
        except ProvisionError:
            raise
        except Exception as exc:
            raise ProvisionError("bootstrap authority transaction failed") from exc
        _, _, bootstrap_sha, bootstrap_count = task_capability_grant_facts(bootstrap)
        state = _advance_state(
            self.state_path,
            self.plan,
            state,
            "bootstrap_issued",
            bootstrap_grants_sha256=bootstrap_sha,
            bootstrap_grants_count=bootstrap_count,
            bootstrap_lease_sha256=result.result_selected_lease_sha256,
            bootstrap_receipt_sha256=result.receipt_sha256,
            bootstrap_transition_sha256=transition_sha256,
        )
        return self._safe_result(state)

    def activate_task(self) -> Mapping[str, object]:
        state = self._state()
        if _state_phase(state) >= _PHASE_ORDER["task_active"]:
            return self._safe_result(state)
        context = self._require_context()
        task_id = self._state_task_id(state)
        binding = _task_context_matches(self.plan, context, task_id)
        request = _activation_request(binding, task_version=0)
        try:
            with SQLiteStorage(self.database_path) as storage:
                authority = AuthorityService(
                    storage,
                    clock=context.trusted_clock,
                    authority_provider=context.authority_provider,
                    project_id=self.plan.gateway_project_id,
                    principal_binding_resolver=context.binding_for_task,
                )
                result = storage.transition_task_with_gateway_receipt(
                    request,
                    actor=f"deployment:{self.plan.candidate_id}",
                    trace_id=request.local_write_invocation_id,
                    authorize=authority.build_gateway_local_authorization_fact,
                )
                if not isinstance(result, GatewayLocalWriteReceipt):
                    raise ProvisionError("task activation was not accepted")
                if (
                    result.result.task_id != task_id
                    or result.result.task_status is not TaskStatus.ACTIVE
                    or result.result.task_version != 1
                ):
                    raise ProvisionError("task activation receipt differs from sealed state")
        except ProvisionError:
            raise
        except Exception as exc:
            raise ProvisionError("task activation transaction failed") from exc
        state = _advance_state(
            self.state_path,
            self.plan,
            state,
            "task_active",
            task_version=1,
            activation_request_sha256=request.request_sha256,
            activation_receipt_sha256=result.receipt_sha256,
        )
        return self._safe_result(state)

    def restrict_to_runtime(
        self,
        presentation_path: Path,
        requested_expires_at: str,
        binding_output: Path | None,
    ) -> Mapping[str, object]:
        state = self._state()
        context = self._require_context()
        task_id = self._state_task_id(state)
        binding = _task_context_matches(self.plan, context, task_id)
        runtime = _runtime_grants(task_id, self.plan)
        bootstrap = _bootstrap_grants(runtime, task_id)
        if _state_phase(state) < _PHASE_ORDER["runtime_restricted"]:
            if _state_phase(state) < _PHASE_ORDER["task_active"]:
                raise ProvisionError("runtime restriction requires an active handoff task")
            presentation = _read_opaque_presentation(presentation_path)
            try:
                with SQLiteStorage(self.database_path) as storage:
                    authority = AuthorityService(
                        storage,
                        clock=context.trusted_clock,
                        authority_provider=context.authority_provider,
                        project_id=self.plan.gateway_project_id,
                        principal_binding_resolver=context.binding_for_task,
                    )
                    result = authority.apply_authority_change(
                        presentation,
                        requested_lease_expires_at=requested_expires_at,
                        actor=f"deployment:{self.plan.candidate_id}",
                        trace_id=_canonical_uuid(
                            "harness.gateway.final-handoff.restrict.v1:" + task_id
                        ),
                    )
                    if not isinstance(result, AuthorityReceipt):
                        raise ProvisionError("runtime restriction was not accepted")
                    _receipt_matches(
                        result,
                        action=AuthorityAction.RESTRICT,
                        binding=binding,
                        prior=bootstrap,
                        result=runtime,
                    )
                    current = storage.read_current_task_authority(binding)
                    if (
                        current is None
                        or current[0].lease_sha256 != result.result_selected_lease_sha256
                        or current[1].head_transition_id != result.authority_transition_id
                    ):
                        raise ProvisionError("runtime authority head differs from receipt")
                    transition_sha256 = current[1].head_transition_sha256
                    evaluation = authority.evaluate_current_grants(
                        operation_task_id=task_id, required_grants=runtime
                    )
                    if not isinstance(evaluation, AuthorityEvaluation):
                        raise ProvisionError("runtime lease is not currently effective")
                    task = storage.get_task(task_id)
                    if task.status is not TaskStatus.ACTIVE or task.version != 1:
                        raise ProvisionError("handoff task is not active at version one")
            except ProvisionError:
                raise
            except Exception as exc:
                raise ProvisionError("runtime restriction transaction failed") from exc
            _, _, runtime_sha, runtime_count = task_capability_grant_facts(runtime)
            state = _advance_state(
                self.state_path,
                self.plan,
                state,
                "runtime_restricted",
                runtime_grants_sha256=runtime_sha,
                runtime_grants_count=runtime_count,
                runtime_lease_sha256=result.result_selected_lease_sha256,
                runtime_receipt_sha256=result.receipt_sha256,
                runtime_transition_sha256=transition_sha256,
            )
        if binding_output is not None:
            binding_sha = self._write_or_verify_binding(binding_output, state, task_id)
            state = self._state()
            if state["binding_sha256"] != binding_sha:
                state = _advance_state(
                    self.state_path,
                    self.plan,
                    state,
                    "runtime_restricted",
                    binding_sha256=binding_sha,
                )
        return self._safe_result(state)

    def verify(self, binding_path: Path) -> Mapping[str, object]:
        state = self._state()
        if _state_phase(state) != _PHASE_ORDER["runtime_restricted"]:
            raise ProvisionError("handoff provision is not complete")
        _verify_worktree(self.plan)
        context = self._require_context()
        task_id = self._state_task_id(state)
        runtime = _runtime_grants(task_id, self.plan)
        with SQLiteStorage(self.database_path) as storage:
            task = storage.get_task(task_id)
            if task.status is not TaskStatus.ACTIVE or task.version != 1:
                raise ProvisionError("handoff task is not active at version one")
            authority = AuthorityService(
                storage,
                clock=context.trusted_clock,
                authority_provider=context.authority_provider,
                project_id=self.plan.gateway_project_id,
                principal_binding_resolver=context.binding_for_task,
            )
            evaluation = authority.evaluate_current_grants(
                operation_task_id=task_id, required_grants=runtime
            )
        if not isinstance(evaluation, AuthorityEvaluation):
            raise ProvisionError("runtime lease is not currently effective")
        manifest = handoff_binding.load_handoff_binding(binding_path)
        if (
            manifest.binding_sha256 != state["binding_sha256"]
            or manifest.task_id != task_id
            or manifest.task_version != 1
            or manifest.gateway_source_commit != self.plan.gateway_source_commit
            or manifest.workspace_root != self.plan.workspace_root
        ):
            raise ProvisionError("sealed binding differs from provisioned handoff")
        return self._safe_result(state)

    def _verify_created_task(self, state: Mapping[str, object]) -> None:
        context = self._require_context()
        task_id = self._state_task_id(state)
        with SQLiteStorage(self.database_path) as storage:
            task = storage.get_task(task_id)
        if task.workspace_root != self.plan.workspace_root:
            raise ProvisionError("existing task differs from sealed worktree")
        _task_context_matches(self.plan, context, task_id)

    def _write_or_verify_binding(
        self, output: Path, state: Mapping[str, object], task_id: str
    ) -> str:
        # The two digest implementations intentionally coincide on the target
        # Linux path.  This catches accidental non-VPS / path-normalization use
        # before a candidate can consume the manifest.
        if handoff_binding.workspace_root_authority_sha256(self.plan.workspace_root) != workspace_root_resource_sha256(
            self.plan.workspace_root
        ):
            raise ProvisionError("candidate binding requires the canonical VPS workspace path")
        runtime = _runtime_grants(task_id, self.plan)
        bootstrap = _bootstrap_grants(runtime, task_id)
        _, _, runtime_sha, runtime_count = task_capability_grant_facts(runtime)
        _, _, bootstrap_sha, bootstrap_count = task_capability_grant_facts(bootstrap)
        payload: dict[str, object] = {
            "backend_endpoint": self.plan.backend_endpoint,
            "backend_mode": self.plan.backend_mode,
            "backend_source_commit": self.plan.backend_source_commit,
            "backend_workspace_path": self.plan.backend_workspace_path,
            "backend_workspace_root": self.plan.backend_workspace_root,
            "binding_schema_version": handoff_binding.BINDING_SCHEMA_VERSION,
            "bootstrap_grants_count": bootstrap_count,
            "bootstrap_grants_sha256": bootstrap_sha,
            "candidate_id": self.plan.candidate_id,
            "catalog_lock_sha256": self.plan.catalog_lock_sha256,
            "catalog_sha256": self.plan.catalog_sha256,
            "execution_target_id": self.plan.execution_target_id,
            "gateway_project_id": self.plan.gateway_project_id,
            "gateway_source_commit": self.plan.gateway_source_commit,
            "logical_resource_audience": handoff_binding.LOGICAL_RESOURCE_AUDIENCE,
            "policy_sha256": self.plan.policy_sha256,
            "protocol_version": self.plan.protocol_version,
            "public_tool_count": self.plan.public_tool_count,
            "runtime_required_grants_count": runtime_count,
            "runtime_required_grants_sha256": runtime_sha,
            "server_name": self.plan.server_name,
            "server_version": self.plan.server_version,
            "task_id": task_id,
            "task_version": 1,
            "workspace_root": self.plan.workspace_root,
            "workspace_root_id": self.plan.workspace_root_id,
            "workspace_root_sha256": handoff_binding.workspace_root_authority_sha256(
                self.plan.workspace_root
            ),
            "worktree_branch": self.plan.worktree_branch,
            "worktree_commit": self.plan.worktree_commit,
        }
        payload["binding_sha256"] = hashlib.sha256(_canonical_json(payload)).hexdigest()
        if output.exists():
            existing = handoff_binding.load_handoff_binding(output)
            if existing.binding_sha256 != payload["binding_sha256"]:
                raise ProvisionError("existing sealed binding differs")
            return existing.binding_sha256
        _write_new_json(output, payload)
        loaded = handoff_binding.load_handoff_binding(output)
        if loaded.binding_sha256 != payload["binding_sha256"]:
            raise ProvisionError("sealed binding self-verification failed")
        return loaded.binding_sha256

    @staticmethod
    def _state_task_id(state: Mapping[str, object]) -> str:
        return _require_uuid(state.get("task_id"), "task_id")

    @staticmethod
    def _safe_result(state: Mapping[str, object]) -> dict[str, object]:
        """Return only task/state/digest facts, never presentations or keys."""

        return {
            key: state[key]
            for key in (
                "phase",
                "task_id",
                "task_version",
                "task_create_request_sha256",
                "bootstrap_grants_sha256",
                "bootstrap_lease_sha256",
                "runtime_grants_sha256",
                "runtime_lease_sha256",
                "binding_sha256",
            )
        }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="handoff_provision.py")
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--database", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare-worktree")
    create = commands.add_parser("create-task")
    create.add_argument("--runtime-context", required=True)
    create.add_argument("--create-grant-presentation", required=True, type=Path)
    bootstrap = commands.add_parser("bootstrap-lease")
    bootstrap.add_argument("--runtime-context", required=True)
    bootstrap.add_argument("--authority-presentation", required=True, type=Path)
    bootstrap.add_argument("--requested-expires-at", required=True)
    activate = commands.add_parser("activate-task")
    activate.add_argument("--runtime-context", required=True)
    restrict = commands.add_parser("restrict-runtime")
    restrict.add_argument("--runtime-context", required=True)
    restrict.add_argument("--authority-presentation", required=True, type=Path)
    restrict.add_argument("--requested-expires-at", required=True)
    restrict.add_argument("--binding-output", required=True, type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("--runtime-context", required=True)
    verify.add_argument("--binding-output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        plan = HandoffPlan.load(args.plan)
        plan.assert_final_deployment_target()
        context = (
            None
            if args.command == "prepare-worktree"
            else load_runtime_context(args.runtime_context)
        )
        provisioner = HandoffProvisioner(
            plan=plan,
            state_path=args.state,
            database_path=args.database,
            context=context,
        )
        if args.command == "prepare-worktree":
            result = provisioner.prepare_worktree()
        elif args.command == "create-task":
            result = provisioner.create_task(args.create_grant_presentation)
        elif args.command == "bootstrap-lease":
            result = provisioner.issue_bootstrap_lease(
                args.authority_presentation, args.requested_expires_at
            )
        elif args.command == "activate-task":
            result = provisioner.activate_task()
        elif args.command == "restrict-runtime":
            result = provisioner.restrict_to_runtime(
                args.authority_presentation,
                args.requested_expires_at,
                args.binding_output,
            )
        else:
            result = provisioner.verify(args.binding_output)
    except (ProvisionError, ValidationError):
        print("HANDOFF_PROVISION_RESULT=failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
