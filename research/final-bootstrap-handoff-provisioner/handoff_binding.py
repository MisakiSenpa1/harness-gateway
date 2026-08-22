"""Canonical non-secret binding for a final isolated Gateway candidate.

The manifest is a deployment artifact, not a public Gateway input.  It binds
one Candidate-Final process to exactly one final Coding Tools Backend Mode
listener and one handoff task workspace.  The normal source client remains
pinned to its public upstream identity; this overlay verifies a separate,
literal loopback transport route without accepting any caller-controlled
endpoint or working-directory value.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Mapping


BINDING_SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 32 * 1024
LOOPBACK_BACKEND_ENDPOINT = "http://127.0.0.1:28668/mcp"
LOOPBACK_BACKEND_MODE = "harness_backend_mode"
LOGICAL_RESOURCE_AUDIENCE = "https://mcp.oceanode.space/mcp"
CTM_WORKSPACE_PARENT = "/srv/chatgpt-mcp-workspace"
EXPECTED_SERVER_NAME = "coding-tools-mcp"
EXPECTED_SERVER_VERSION = "0.2.2"
EXPECTED_PROTOCOL_VERSION = "2025-11-25"
EXPECTED_BOOTSTRAP_GRANTS_COUNT = 9
EXPECTED_RUNTIME_GRANTS_COUNT = 8
EXPECTED_PUBLIC_TOOL_COUNT = 21
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_TOKEN = re.compile(r"[a-z0-9][a-z0-9._:-]*")
_BRANCH = re.compile(r"task/[a-z0-9][a-z0-9._/-]*")
_CANDIDATE_ID = re.compile(r"candidate-final-[0-9a-f]{7,40}")
_REQUIRED_FIELDS = frozenset(
    {
        "backend_endpoint",
        "backend_mode",
        "backend_source_commit",
        "backend_workspace_path",
        "backend_workspace_root",
        "binding_schema_version",
        "binding_sha256",
        "bootstrap_grants_count",
        "bootstrap_grants_sha256",
        "candidate_id",
        "catalog_lock_sha256",
        "catalog_sha256",
        "execution_target_id",
        "gateway_project_id",
        "gateway_source_commit",
        "logical_resource_audience",
        "policy_sha256",
        "protocol_version",
        "public_tool_count",
        "runtime_required_grants_count",
        "runtime_required_grants_sha256",
        "server_name",
        "server_version",
        "task_id",
        "task_version",
        "workspace_root",
        "workspace_root_id",
        "workspace_root_sha256",
        "worktree_branch",
        "worktree_commit",
    }
)


class HandoffBindingError(ValueError):
    """A static candidate binding is malformed or does not match its target."""


@dataclass(frozen=True, slots=True)
class HandoffBinding:
    candidate_id: str
    gateway_source_commit: str
    backend_source_commit: str
    backend_endpoint: str
    backend_mode: str
    backend_workspace_path: str
    backend_workspace_root: str
    logical_resource_audience: str
    execution_target_id: str
    protocol_version: str
    server_name: str
    server_version: str
    policy_sha256: str
    catalog_lock_sha256: str
    catalog_sha256: str
    public_tool_count: int
    task_id: str
    task_version: int
    gateway_project_id: str
    workspace_root_id: str
    workspace_root: str
    workspace_root_sha256: str
    worktree_branch: str
    worktree_commit: str
    bootstrap_grants_sha256: str
    bootstrap_grants_count: int
    runtime_required_grants_sha256: str
    runtime_required_grants_count: int
    binding_sha256: str

    def runtime_environment(self, inherited: Mapping[str, str] | None = None) -> dict[str, str]:
        """Return only manifest-derived RuntimeConfig binding variables.

        Any preexisting divergent value is rejected rather than silently
        overriding the sealed task/workspace binding.
        """

        values = {
            "GATEWAY_PROJECT_ID": self.gateway_project_id,
            "GATEWAY_TASK_ID": self.task_id,
            "GATEWAY_WORKSPACE_ROOT_ID": self.workspace_root_id,
            "WORKSPACE_ROOT": self.workspace_root,
        }
        if inherited is not None:
            for key, expected in values.items():
                observed = inherited.get(key)
                if observed is not None and observed != expected:
                    raise HandoffBindingError(f"{key} conflicts with handoff binding")
        return values


def _reject_duplicate_object(pairs: list[tuple[object, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in result:
            raise HandoffBindingError("manifest JSON has duplicate or invalid keys")
        result[key] = value
    return result


def _canonical_json(value: object) -> bytes:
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
        raise HandoffBindingError("manifest JSON is not canonicalizable") from exc


def _binding_digest(value: Mapping[str, object]) -> str:
    payload = dict(value)
    payload.pop("binding_sha256", None)
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def _sha(value: object, field: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise HandoffBindingError(f"{field} must be a lowercase SHA-256")
    return value


def _commit(value: object, field: str) -> str:
    if not isinstance(value, str) or _COMMIT.fullmatch(value) is None:
        raise HandoffBindingError(f"{field} must be a full lowercase commit SHA")
    return value


def _token(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value.encode("utf-8")) > 256
        or _TOKEN.fullmatch(value) is None
    ):
        raise HandoffBindingError(f"{field} is not a bounded authority token")
    return value


def _absolute_posix_path(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value.encode("utf-8")) > 4096
        or "\\" in value
        or "\x00" in value
        or not value.startswith("/")
        or value.startswith("//")
    ):
        raise HandoffBindingError(f"{field} is not an absolute POSIX path")
    pure = PurePosixPath(value)
    if str(pure) != value or any(part in {".", ".."} for part in pure.parts):
        raise HandoffBindingError(f"{field} is not normalized")
    return value


def _backend_workspace_path(value: object) -> str:
    # The CTM process itself must be rooted at the handoff worktree.  The only
    # valid backend-relative CWD is therefore '.', not a mutable subdirectory.
    if value != ".":
        raise HandoffBindingError("backend_workspace_path must be literal '.'")
    return "."


def workspace_root_authority_sha256(workspace_root: str) -> str:
    """Reproduce the accepted schema-1 workspace resource digest exactly."""

    normalized = _absolute_posix_path(workspace_root, "workspace_root")
    value = {
        "digest_domain": "harness.gateway.resource.workspace_root.v1",
        "schema_version": 1,
        "workspace_root": normalized,
    }
    return hashlib.sha256(_canonical_json(value)[:-1]).hexdigest()


def _as_binding(value: Mapping[str, object]) -> HandoffBinding:
    if set(value) != _REQUIRED_FIELDS:
        unknown = sorted(set(value) - _REQUIRED_FIELDS)
        missing = sorted(_REQUIRED_FIELDS - set(value))
        raise HandoffBindingError(
            "manifest fields differ"
            + (f"; unknown={unknown}" if unknown else "")
            + (f"; missing={missing}" if missing else "")
        )
    if value.get("binding_schema_version") != BINDING_SCHEMA_VERSION:
        raise HandoffBindingError("binding schema version differs")
    binding_sha256 = _sha(value.get("binding_sha256"), "binding_sha256")
    if binding_sha256 != _binding_digest(value):
        raise HandoffBindingError("binding SHA-256 differs")
    candidate_id = value.get("candidate_id")
    if not isinstance(candidate_id, str) or _CANDIDATE_ID.fullmatch(candidate_id) is None:
        raise HandoffBindingError("candidate_id is not a final candidate identifier")
    workspace_root = _absolute_posix_path(value.get("workspace_root"), "workspace_root")
    backend_workspace_root = _absolute_posix_path(
        value.get("backend_workspace_root"), "backend_workspace_root"
    )
    if backend_workspace_root != workspace_root:
        raise HandoffBindingError("backend workspace root differs from task workspace")
    expected_prefix = CTM_WORKSPACE_PARENT + "/"
    if not workspace_root.startswith(expected_prefix):
        raise HandoffBindingError("workspace root is outside the fixed CTM parent")
    if workspace_root_authority_sha256(workspace_root) != _sha(
        value.get("workspace_root_sha256"), "workspace_root_sha256"
    ):
        raise HandoffBindingError("workspace root authority digest differs")
    task_id = value.get("task_id")
    if not isinstance(task_id, str):
        raise HandoffBindingError("task_id is invalid")
    try:
        if str(uuid.UUID(task_id)) != task_id:
            raise ValueError
    except (AttributeError, ValueError) as exc:
        raise HandoffBindingError("task_id must be a canonical UUID") from exc
    task_version = value.get("task_version")
    if type(task_version) is not int or task_version < 0:
        raise HandoffBindingError("task_version is invalid")
    worktree_branch = value.get("worktree_branch")
    if (
        not isinstance(worktree_branch, str)
        or len(worktree_branch.encode("utf-8")) > 255
        or _BRANCH.fullmatch(worktree_branch) is None
        or ".." in worktree_branch.split("/")
    ):
        raise HandoffBindingError("worktree_branch is invalid")
    gateway_source_commit = _commit(
        value.get("gateway_source_commit"), "gateway_source_commit"
    )
    worktree_commit = _commit(value.get("worktree_commit"), "worktree_commit")
    if worktree_commit != gateway_source_commit:
        raise HandoffBindingError("worktree commit differs from final Gateway source")
    if value.get("backend_endpoint") != LOOPBACK_BACKEND_ENDPOINT:
        raise HandoffBindingError("backend endpoint is not the exact loopback route")
    if value.get("backend_mode") != LOOPBACK_BACKEND_MODE:
        raise HandoffBindingError("backend mode differs")
    if value.get("logical_resource_audience") != LOGICAL_RESOURCE_AUDIENCE:
        raise HandoffBindingError("logical resource audience differs")
    if value.get("protocol_version") != EXPECTED_PROTOCOL_VERSION:
        raise HandoffBindingError("backend protocol differs")
    if value.get("server_name") != EXPECTED_SERVER_NAME:
        raise HandoffBindingError("backend server name differs")
    if value.get("server_version") != EXPECTED_SERVER_VERSION:
        raise HandoffBindingError("backend server version differs")
    if value.get("public_tool_count") != EXPECTED_PUBLIC_TOOL_COUNT:
        raise HandoffBindingError("public tool count differs")
    if value.get("bootstrap_grants_count") != EXPECTED_BOOTSTRAP_GRANTS_COUNT:
        raise HandoffBindingError("bootstrap grant count differs")
    if value.get("runtime_required_grants_count") != EXPECTED_RUNTIME_GRANTS_COUNT:
        raise HandoffBindingError("runtime required grant count differs")
    return HandoffBinding(
        candidate_id=candidate_id,
        gateway_source_commit=gateway_source_commit,
        backend_source_commit=_commit(value.get("backend_source_commit"), "backend_source_commit"),
        backend_endpoint=LOOPBACK_BACKEND_ENDPOINT,
        backend_mode=LOOPBACK_BACKEND_MODE,
        backend_workspace_path=_backend_workspace_path(value.get("backend_workspace_path")),
        backend_workspace_root=backend_workspace_root,
        logical_resource_audience=LOGICAL_RESOURCE_AUDIENCE,
        execution_target_id=_token(value.get("execution_target_id"), "execution_target_id"),
        protocol_version=EXPECTED_PROTOCOL_VERSION,
        server_name=EXPECTED_SERVER_NAME,
        server_version=EXPECTED_SERVER_VERSION,
        policy_sha256=_sha(value.get("policy_sha256"), "policy_sha256"),
        catalog_lock_sha256=_sha(value.get("catalog_lock_sha256"), "catalog_lock_sha256"),
        catalog_sha256=_sha(value.get("catalog_sha256"), "catalog_sha256"),
        public_tool_count=EXPECTED_PUBLIC_TOOL_COUNT,
        task_id=task_id,
        task_version=task_version,
        gateway_project_id=_token(value.get("gateway_project_id"), "gateway_project_id"),
        workspace_root_id=_token(value.get("workspace_root_id"), "workspace_root_id"),
        workspace_root=workspace_root,
        workspace_root_sha256=_sha(value.get("workspace_root_sha256"), "workspace_root_sha256"),
        worktree_branch=worktree_branch,
        worktree_commit=worktree_commit,
        bootstrap_grants_sha256=_sha(value.get("bootstrap_grants_sha256"), "bootstrap_grants_sha256"),
        bootstrap_grants_count=EXPECTED_BOOTSTRAP_GRANTS_COUNT,
        runtime_required_grants_sha256=_sha(
            value.get("runtime_required_grants_sha256"),
            "runtime_required_grants_sha256",
        ),
        runtime_required_grants_count=EXPECTED_RUNTIME_GRANTS_COUNT,
        binding_sha256=binding_sha256,
    )


def load_handoff_binding(path: str | os.PathLike[str]) -> HandoffBinding:
    """Read one canonical, closed-schema deployment binding without secrets."""

    candidate = Path(path)
    try:
        raw = candidate.read_bytes()
    except OSError as exc:
        raise HandoffBindingError("handoff binding is unavailable") from exc
    if not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        raise HandoffBindingError("handoff binding byte length is invalid")
    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"), object_pairs_hook=_reject_duplicate_object
        )
    except (UnicodeDecodeError, json.JSONDecodeError, HandoffBindingError) as exc:
        raise HandoffBindingError("handoff binding is malformed") from exc
    if not isinstance(value, dict):
        raise HandoffBindingError("handoff binding must be a JSON object")
    if raw != _canonical_json(value):
        raise HandoffBindingError("handoff binding bytes are not canonical")
    return _as_binding(value)


def verify_deployed_workspace(binding: HandoffBinding) -> None:
    """Verify the exact clean Git worktree identity before candidate launch.

    A ``.git`` marker alone is insufficient: it could point at another branch
    or commit after the manifest was created.  The checks intentionally retain
    no remote URL, command output, credential, or working-directory override.
    """

    try:
        resolved = Path(binding.workspace_root).resolve(strict=True)
    except OSError as exc:
        raise HandoffBindingError("handoff workspace is unavailable") from exc
    resolved_text = str(resolved)
    if resolved_text != binding.workspace_root:
        raise HandoffBindingError("handoff workspace resolves to a different path")
    if not (resolved / ".git").exists():
        raise HandoffBindingError("handoff workspace is not a Git worktree")
    if workspace_root_authority_sha256(resolved_text) != binding.workspace_root_sha256:
        raise HandoffBindingError("deployed workspace authority digest differs")
    for arguments, expected, detail in (
        (("branch", "--show-current"), binding.worktree_branch, "branch"),
        (("rev-parse", "HEAD"), binding.worktree_commit, "commit"),
    ):
        try:
            completed = subprocess.run(
                ("git", "-C", resolved_text, *arguments),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise HandoffBindingError("handoff workspace Git verification failed") from exc
        if completed.returncode != 0 or len(completed.stdout) > 512:
            raise HandoffBindingError("handoff workspace Git verification failed")
        try:
            observed = completed.stdout.decode("ascii", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise HandoffBindingError("handoff workspace Git verification failed") from exc
        if observed != expected:
            raise HandoffBindingError(f"handoff workspace {detail} differs")
