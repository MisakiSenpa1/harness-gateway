"""Bounded control plane for an isolated Candidate-Final deployment.

This module acts on its sibling ``candidate-final-<sha>`` directory and the
retained Candidate-B process lifecycle only through bounded deployment
metadata. It never edits Candidate-B source/data, the direct Coding Tools MCP
service, or Stable A. Promotion stops the known-good Candidate-B process only
after the final canary is healthy; rollback can replace an exactly witnessed
degraded Candidate-B owner before restarting the same Candidate-B deployment,
without copying or downgrading SQLite.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from mtls_lifecycle import MTLSLifecycleError, active_bundle, restore_generation, rotate_bundle


ROOT = Path(__file__).resolve().parent
E5_ROOT = ROOT.parent
CANDIDATE_B_ROOT = E5_ROOT / "candidate-b"
SOURCE_ROOT = ROOT / "source"
SOURCE_COMMIT_PATH = SOURCE_ROOT / "SOURCE_COMMIT"
HANDOFF_PLAN_PATH = ROOT / "handoff-plan.json"
HANDOFF_STATE_PATH = ROOT / "handoff-state.json"
HANDOFF_BINDING_PATH = ROOT / "handoff-binding.json"
PREDECESSOR_PATH = ROOT / "predecessor.json"
CATALOG_LOCK_PATH = ROOT / "catalog" / "coding-tools-vps.catalog.observed.json"
DATABASE_PATH = ROOT / "data" / "gateway.sqlite3"
PYTHON = E5_ROOT / "venv" / "bin" / "python"
LAUNCH = ROOT / "launch_gateway.py"
RUNTIME = ROOT / "gateway_runtime.py"
PID_FILE = ROOT / "run" / "gateway.pid"
RUN_FILE = ROOT / "run" / "gateway.json"
LOG_FILE = ROOT / "logs" / "gateway.log"

CANARY_GATEWAY_PORT = 28667
CANARY_INTROSPECTION_PORT = 28544
CANDIDATE_B_CANARY_GATEWAY_PORT = 28666
CANDIDATE_B_CANARY_INTROSPECTION_PORT = 28665
PUBLIC_GATEWAY_PORT = 18765
PUBLIC_INTROSPECTION_PORT = 28444
PUBLIC_ORIGIN = "https://harness.oceanode.space"
UPSTREAM_AUTHORIZATION_PREFIX = "https://mcp.oceanode.space/oauth/authorize?"
EXPECTED_POLICY_SHA256 = "e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717"
EXPECTED_CATALOG_LOCK_SHA256 = "3cae38c561667c194f1be4575636e0463562b899277ecd1d286721c2dc15cab3"
EXPECTED_CATALOG_SHA256 = "82613e68636da2669b2fd4398440ce1a5c211282aec5696d80ae865661c285c8"
KNOWN_GOOD_CANDIDATE_B_LOCK_SHA256 = "219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd"
CANDIDATE_B_PID_FILE = CANDIDATE_B_ROOT / "run" / "gateway.pid"
CANDIDATE_B_RUN_FILE = CANDIDATE_B_ROOT / "run" / "gateway.json"
CANDIDATE_B_LOG_FILE = CANDIDATE_B_ROOT / "logs" / "gateway.log"
CANDIDATE_B_SCOPES = (
    "coding.mutate",
    "coding.read",
    "coding.session",
    "harness.read",
    "harness.task.create",
    "harness.write",
)
OAUTH_RESTART_RESPONSE_TIMEOUT_SECONDS = 20
PREDECESSOR_SCHEMA_VERSION = 1
CANDIDATE_HEALTH_RESPONSE_TIMEOUT_SECONDS = 30
CTM_BACKEND_PORT = 28668
CTM_BACKEND_RESPONSE_TIMEOUT_SECONDS = 10
CTM_BACKEND_START_TIMEOUT_SECONDS = 15
OFFSITE_REMOTE_NAME = "github"
CTM_BACKEND_SOURCE_ROOT = Path(
    "/srv/chatgpt-mcp-workspace/research/coding-tools-mcp-harness-backend-mode"
)
CTM_BACKEND_PYTHON = Path("/usr/bin/python3")


def _mtls_root() -> Path:
    """Return Candidate-Final-owned mTLS state, never Candidate-B material."""

    return ROOT / "data" / "mtls"


def _canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        + b"\n"
    )


def _predecessor() -> tuple[Path, dict[str, str]]:
    """Load one sealed Candidate-Final predecessor descriptor fail-closed."""

    try:
        raw = PREDECESSOR_PATH.read_bytes()
    except OSError as exc:
        raise RuntimeError("candidate predecessor descriptor is unavailable") from exc
    if not 1 <= len(raw) <= 4_096:
        raise RuntimeError("candidate predecessor descriptor is invalid")
    try:
        value = json.loads(raw.decode("ascii", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("candidate predecessor descriptor is malformed") from exc
    if (
        not isinstance(value, dict)
        or raw != _canonical_json(value)
        or set(value)
        != {
            "binding_sha256",
            "candidate_id",
            "schema_version",
            "source_commit",
            "task_id",
        }
        or value.get("schema_version") != PREDECESSOR_SCHEMA_VERSION
    ):
        raise RuntimeError("candidate predecessor descriptor differs")
    candidate_id = value.get("candidate_id")
    source_commit = value.get("source_commit")
    binding_sha256 = value.get("binding_sha256")
    task_id = value.get("task_id")
    if (
        not isinstance(candidate_id, str)
        or not candidate_id.startswith("candidate-final-")
        or candidate_id == ROOT.name
        or not isinstance(source_commit, str)
        or len(source_commit) != 40
        or any(character not in "0123456789abcdef" for character in source_commit)
        or candidate_id != "candidate-final-" + source_commit[:7]
        or not isinstance(binding_sha256, str)
        or len(binding_sha256) != 64
        or any(character not in "0123456789abcdef" for character in binding_sha256)
        or not isinstance(task_id, str)
    ):
        raise RuntimeError("candidate predecessor descriptor is invalid")
    try:
        predecessor_root = (E5_ROOT / candidate_id).resolve(strict=True)
        expected_root = E5_ROOT.resolve(strict=True)
    except OSError as exc:
        raise RuntimeError("candidate predecessor root is unavailable") from exc
    if predecessor_root.parent != expected_root or predecessor_root.name != candidate_id:
        raise RuntimeError("candidate predecessor root differs")
    _install_source_paths()
    from handoff_binding import HandoffBindingError, load_handoff_binding, verify_deployed_workspace

    try:
        binding = load_handoff_binding(predecessor_root / "handoff-binding.json")
        verify_deployed_workspace(binding)
    except HandoffBindingError as exc:
        raise RuntimeError("candidate predecessor binding verification failed") from exc
    if (
        binding.candidate_id != candidate_id
        or binding.gateway_source_commit != source_commit
        or binding.binding_sha256 != binding_sha256
        or binding.task_id != task_id
    ):
        raise RuntimeError("candidate predecessor binding differs")
    return predecessor_root, {
        "binding_sha256": binding_sha256,
        "candidate_id": candidate_id,
        "source_commit": source_commit,
        "task_id": task_id,
    }


def _source_paths() -> tuple[Path, Path, Path]:
    paths = (
        SOURCE_ROOT / "src",
        SOURCE_ROOT / "research" / "final-bootstrap-candidate-route",
        SOURCE_ROOT / "research" / "final-bootstrap-handoff-provisioner",
    )
    required = (
        paths[0] / "harness_gateway" / "__init__.py",
        paths[1] / "candidate_loopback_backend.py",
        paths[2] / "handoff_binding.py",
        paths[2] / "handoff_provision.py",
        paths[2] / "candidate_handoff_runner.py",
    )
    if any(not path.is_file() for path in required):
        raise RuntimeError("final source archive deployment modules are unavailable")
    return paths


def _install_source_paths() -> tuple[Path, Path, Path]:
    paths = _source_paths()
    for path in reversed(paths):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    return paths


def _source_commit() -> str:
    try:
        value = SOURCE_COMMIT_PATH.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise RuntimeError("final source archive commit marker is unavailable") from exc
    if len(value) != 40 or any(character not in "0123456789abcdef" for character in value):
        raise RuntimeError("final source archive commit marker is invalid")
    return value


def _handoff_plan() -> object:
    _install_source_paths()
    import handoff_provision as provision

    try:
        plan = provision.HandoffPlan.load(HANDOFF_PLAN_PATH)
        plan.assert_final_deployment_target()
    except Exception as exc:
        raise RuntimeError("sealed handoff plan verification failed") from exc
    if (
        plan.candidate_id != ROOT.name
        or ROOT.name != "candidate-final-" + plan.gateway_source_commit[:7]
        or plan.gateway_source_commit != plan.worktree_commit
        or _source_commit() != plan.gateway_source_commit
        or plan.policy_sha256 != EXPECTED_POLICY_SHA256
        or plan.catalog_lock_sha256 != EXPECTED_CATALOG_LOCK_SHA256
        or plan.catalog_sha256 != EXPECTED_CATALOG_SHA256
        or plan.public_tool_count != 21
    ):
        raise RuntimeError("sealed handoff plan differs from final candidate")
    return plan


def _binding() -> object:
    _install_source_paths()
    from handoff_binding import HandoffBindingError, load_handoff_binding, verify_deployed_workspace

    try:
        binding = load_handoff_binding(HANDOFF_BINDING_PATH)
        verify_deployed_workspace(binding)
    except HandoffBindingError as exc:
        raise RuntimeError("sealed handoff binding verification failed") from exc
    if (
        binding.candidate_id != ROOT.name
        or ROOT.name != "candidate-final-" + binding.gateway_source_commit[:7]
        or binding.gateway_source_commit != _source_commit()
        or binding.policy_sha256 != EXPECTED_POLICY_SHA256
        or binding.catalog_lock_sha256 != EXPECTED_CATALOG_LOCK_SHA256
        or binding.catalog_sha256 != EXPECTED_CATALOG_SHA256
        or binding.public_tool_count != 21
        or binding.runtime_required_grants_count != 8
        or binding.task_version != 1
    ):
        raise RuntimeError("sealed handoff binding differs from final candidate")
    return binding


def _verify_catalog_lock() -> None:
    try:
        raw = CATALOG_LOCK_PATH.read_bytes()
    except OSError as exc:
        raise RuntimeError("regenerated observed catalog lock is unavailable") from exc
    if hashlib.sha256(raw).hexdigest() != EXPECTED_CATALOG_LOCK_SHA256:
        raise RuntimeError("regenerated observed catalog lock digest differs")


def _assert_staged_for_handoff() -> object:
    plan = _handoff_plan()
    _verify_catalog_lock()
    if not PYTHON.is_file() or not RUNTIME.is_file() or not LAUNCH.is_file():
        raise RuntimeError("candidate deployment launcher is unavailable")
    return plan


def _assert_materialized() -> object:
    binding = _binding()
    _verify_catalog_lock()
    if not DATABASE_PATH.is_file():
        raise RuntimeError("preprovisioned Candidate-B database copy is unavailable")
    if not PYTHON.is_file() or not RUNTIME.is_file() or not LAUNCH.is_file():
        raise RuntimeError("candidate deployment launcher is unavailable")
    return binding


def _request(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 10,
) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        data = response.read(65_537)
        if len(data) > 65_536:
            raise RuntimeError("candidate response exceeds verification bound")
        return response.status, {key.lower(): value for key, value in response.headers.items()}, data


def _json_request(
    url: str, value: object, *, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], dict[str, object]]:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    status, response_headers, body = _request(
        url,
        method="POST",
        body=payload,
        headers={"Accept": "application/json", "Content-Type": "application/json", **(headers or {})},
    )
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("candidate JSON response is malformed") from exc
    if not isinstance(decoded, dict):
        raise RuntimeError("candidate JSON response is not an object")
    return status, response_headers, decoded


def _pid() -> int | None:
    if not PID_FILE.is_file():
        return None
    value = PID_FILE.read_text(encoding="ascii").strip()
    if not value.isdecimal():
        raise RuntimeError("candidate PID file is invalid")
    return int(value)


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _run_metadata() -> dict[str, object]:
    try:
        value = json.loads(RUN_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeError("candidate run metadata is invalid") from exc
    if not isinstance(value, dict) or set(value) != {
        "binding_sha256",
        "gateway_port",
        "introspection_port",
    }:
        raise RuntimeError("candidate run metadata differs")
    if (
        not isinstance(value["gateway_port"], int)
        or not isinstance(value["introspection_port"], int)
        or not isinstance(value["binding_sha256"], str)
        or not 1 <= value["gateway_port"] <= 65535
        or not 1 <= value["introspection_port"] <= 65535
    ):
        raise RuntimeError("candidate run metadata is invalid")
    return value


def _gateway_port() -> int:
    return int(_run_metadata()["gateway_port"])


def health(port: int) -> dict[str, object]:
    status, _headers, body = _request(
        f"http://127.0.0.1:{port}/healthz",
        timeout=CANDIDATE_HEALTH_RESPONSE_TIMEOUT_SECONDS,
    )
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("candidate health is malformed") from exc
    if status != 200 or not isinstance(value, dict):
        raise RuntimeError("candidate health is unavailable")
    return value


def _assert_final_health(report: dict[str, object]) -> None:
    binding = _binding()
    expected = {
        "authority_ready": True,
        "catalog_lock_sha256": EXPECTED_CATALOG_LOCK_SHA256,
        "database_reachable": True,
        "database_schema_version": 9,
        "enable_e4": True,
        "introspection_mtls_state": "valid",
        "journal_mode": "wal",
        "status": "ok",
        "task_id": binding.task_id,
    }
    observed = {key: report.get(key) for key in expected}
    if observed != expected:
        raise RuntimeError("candidate final health fingerprint differs")
    expires_in = report.get("introspection_mtls_expires_in_seconds")
    if (
        isinstance(expires_in, bool)
        or not isinstance(expires_in, int)
        or not 1 <= expires_in <= 367 * 24 * 60 * 60
    ):
        raise RuntimeError("candidate final mTLS health differs")


def _port_free(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError as exc:
            raise RuntimeError("candidate port is occupied") from exc


def _port_closed(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.2)
        return probe.connect_ex(("127.0.0.1", port)) != 0


def _candidate_ports_closed(*, gateway_port: int, introspection_port: int) -> bool:
    """Require both private listeners to close before a restart may bind.

    The Gateway health listener can close before the mTLS introspection
    listener finishes its own shutdown.  A restart that observes only the
    former races the fixed introspection port and fails non-deterministically.
    """

    return _port_closed(gateway_port) and _port_closed(introspection_port)


def _candidate_binding_for_root(candidate_root: Path) -> object:
    """Load one exact Candidate-Final binding for deployment-only CTM control."""

    _install_source_paths()
    from handoff_binding import HandoffBindingError, load_handoff_binding, verify_deployed_workspace

    try:
        root = candidate_root.resolve(strict=True)
        binding = load_handoff_binding(root / "handoff-binding.json")
        verify_deployed_workspace(binding)
    except (OSError, HandoffBindingError) as exc:
        raise RuntimeError("Candidate-Final CTM binding verification failed") from exc
    if (
        root.parent != E5_ROOT.resolve(strict=True)
        or binding.candidate_id != root.name
        or binding.backend_endpoint != f"http://127.0.0.1:{CTM_BACKEND_PORT}/mcp"
        or binding.backend_mode != "harness_backend_mode"
        or binding.backend_workspace_path != "."
        or binding.backend_workspace_root != binding.workspace_root
        or binding.worktree_commit != binding.gateway_source_commit
    ):
        raise RuntimeError("Candidate-Final CTM binding differs")
    return binding


def _ctm_pid_file(candidate_root: Path) -> Path:
    return candidate_root / "run" / "ctm.pid"


def _ctm_log_file(candidate_root: Path) -> Path:
    return candidate_root / "logs" / "ctm.log"


def _ctm_pid(candidate_root: Path) -> int | None:
    path = _ctm_pid_file(candidate_root)
    if not path.is_file():
        return None
    value = path.read_text(encoding="ascii").strip()
    if not value.isdecimal():
        raise RuntimeError("Candidate-Final CTM PID file is invalid")
    return int(value)


def _ctm_runtime_root(binding: object) -> Path:
    try:
        workspace = Path(binding.backend_workspace_root).resolve(strict=True)
    except OSError as exc:
        raise RuntimeError("Candidate-Final CTM workspace is unavailable") from exc
    if str(workspace) != binding.backend_workspace_root or not workspace.is_dir():
        raise RuntimeError("Candidate-Final CTM workspace differs")
    return workspace.parent / (
        ".ctm-runtime-harness-backend-" + binding.gateway_source_commit[:7]
    )


def _ctm_source_preflight(binding: object) -> None:
    if not CTM_BACKEND_SOURCE_ROOT.is_dir() or not CTM_BACKEND_PYTHON.is_file():
        raise RuntimeError("Candidate-Final CTM source runtime is unavailable")
    for arguments, expected in (
        (("rev-parse", "HEAD"), binding.backend_source_commit),
        (("status", "--porcelain=v1"), ""),
    ):
        try:
            completed = subprocess.run(
                ["git", "-C", str(CTM_BACKEND_SOURCE_ROOT), *arguments],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("Candidate-Final CTM source preflight failed") from exc
        if completed.returncode != 0 or len(completed.stdout) > 8_192:
            raise RuntimeError("Candidate-Final CTM source preflight failed")
        try:
            observed = completed.stdout.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise RuntimeError("Candidate-Final CTM source preflight failed") from exc
        if observed != expected:
            raise RuntimeError("Candidate-Final CTM source differs")


def _ctm_call(
    payload: dict[str, object], session_id: str | None = None
) -> tuple[dict[str, object], dict[str, str]]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
        headers["MCP-Protocol-Version"] = "2025-11-25"
    request = urllib.request.Request(
        f"http://127.0.0.1:{CTM_BACKEND_PORT}/mcp",
        data=json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        response = urllib.request.urlopen(
            request, timeout=CTM_BACKEND_RESPONSE_TIMEOUT_SECONDS
        )
    except (OSError, urllib.error.URLError) as exc:
        raise RuntimeError("Candidate-Final CTM endpoint is unavailable") from exc
    with response:
        body = response.read(65_537)
        response_headers = {key.lower(): value for key, value in response.headers.items()}
    if len(body) > 65_536:
        raise RuntimeError("Candidate-Final CTM response exceeds verification bound")
    try:
        raw = body.decode("utf-8", errors="strict")
        if raw.startswith("data: "):
            raw = raw[6:].split("\n", 1)[0]
        value = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("Candidate-Final CTM response is malformed") from exc
    if not isinstance(value, dict):
        raise RuntimeError("Candidate-Final CTM response differs")
    return value, response_headers


def _ctm_backend_health(candidate_root: Path) -> None:
    binding = _candidate_binding_for_root(candidate_root)
    initialize, headers = _ctm_call(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": binding.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "candidate-final-controller", "version": "1"},
            },
        }
    )
    if not isinstance(initialize.get("result"), dict):
        raise RuntimeError("Candidate-Final CTM initialize differs")
    session_id = headers.get("mcp-session-id")
    if not isinstance(session_id, str) or not session_id:
        raise RuntimeError("Candidate-Final CTM session is unavailable")
    response, _headers = _ctm_call(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "server_info", "arguments": {}},
        },
        session_id,
    )
    result = response.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("structuredContent"), dict):
        raise RuntimeError("Candidate-Final CTM server info is unavailable")
    structured = result["structuredContent"]
    landlock = structured.get("landlock")
    exec_policy = structured.get("exec_policy")
    if (
        structured.get("workspace") != binding.backend_workspace_root
        or structured.get("harness_backend_mode") is not True
        or structured.get("permission_mode") != "trusted"
        or structured.get("execution_identity_non_root") is not True
        or not isinstance(landlock, dict)
        or landlock.get("enabled") is not True
        or not isinstance(exec_policy, dict)
        or exec_policy.get("secret_env_filter") != "enabled"
    ):
        raise RuntimeError("Candidate-Final CTM health fingerprint differs")


def _ctm_backend_start(candidate_root: Path) -> None:
    binding = _candidate_binding_for_root(candidate_root)
    _ctm_source_preflight(binding)
    runtime_root = _ctm_runtime_root(binding)
    runtime_tmp = runtime_root / "tmp"
    run_root = candidate_root / "run"
    log_root = candidate_root / "logs"
    for directory in (run_root, log_root, runtime_root, runtime_tmp):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for directory in (runtime_root, runtime_tmp):
        stat_result = directory.stat()
        if stat_result.st_uid != os.getuid() or (stat_result.st_mode & 0o777) != 0o700:
            raise RuntimeError("Candidate-Final CTM runtime root differs")
    prior = _ctm_pid(candidate_root)
    if prior is not None and _pid_exists(prior):
        _ctm_backend_health(candidate_root)
        return
    _ctm_pid_file(candidate_root).unlink(missing_ok=True)
    _port_free("127.0.0.1", CTM_BACKEND_PORT)
    environment = {
        key: value
        for key in ("LANG", "LC_ALL", "PATH", "TZ")
        if isinstance((value := os.environ.get(key)), str) and value
    }
    environment.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(runtime_root),
            "CODING_TOOLS_MCP_RUNTIME_ROOT": str(runtime_root),
            "TMPDIR": str(runtime_tmp),
            "TMP": str(runtime_tmp),
            "TEMP": str(runtime_tmp),
            "XDG_RUNTIME_DIR": str(runtime_root),
        }
    )
    with _ctm_log_file(candidate_root).open("ab") as log:
        process = subprocess.Popen(
            [
                str(CTM_BACKEND_PYTHON),
                "-m",
                "coding_tools_mcp.server",
                "--workspace",
                binding.backend_workspace_root,
                "--host",
                "127.0.0.1",
                "--port",
                str(CTM_BACKEND_PORT),
                "--permission-mode",
                "trusted",
                "--harness-backend-mode",
                "--enable-view-image",
            ],
            cwd=CTM_BACKEND_SOURCE_ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    _ctm_pid_file(candidate_root).write_text(str(process.pid) + "\n", encoding="ascii")
    deadline = time.monotonic() + CTM_BACKEND_START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            _ctm_pid_file(candidate_root).unlink(missing_ok=True)
            raise RuntimeError("Candidate-Final CTM exited during start")
        try:
            _ctm_backend_health(candidate_root)
        except RuntimeError:
            time.sleep(0.2)
            continue
        return
    try:
        os.kill(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    _ctm_pid_file(candidate_root).unlink(missing_ok=True)
    raise RuntimeError("Candidate-Final CTM health timed out")


def _ctm_backend_stop(candidate_root: Path, *, require_healthy: bool = True) -> None:
    pid = _ctm_pid(candidate_root)
    if pid is None or not _pid_exists(pid):
        _ctm_pid_file(candidate_root).unlink(missing_ok=True)
        if require_healthy:
            raise RuntimeError("Candidate-Final CTM owner is unavailable")
        return
    if require_healthy:
        _ctm_backend_health(candidate_root)
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if not _pid_exists(pid) or _port_closed(CTM_BACKEND_PORT):
            _ctm_pid_file(candidate_root).unlink(missing_ok=True)
            return
        time.sleep(0.1)
    raise RuntimeError("Candidate-Final CTM did not stop")


def stop(*, require_healthy: bool = True) -> None:
    pid = _pid()
    if pid is None:
        RUN_FILE.unlink(missing_ok=True)
        return
    if not _pid_exists(pid):
        PID_FILE.unlink(missing_ok=True)
        RUN_FILE.unlink(missing_ok=True)
        return
    metadata = _run_metadata()
    gateway_port = int(metadata["gateway_port"])
    introspection_port = int(metadata["introspection_port"])
    if require_healthy:
        _assert_final_health(health(gateway_port))
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        # A terminated child can remain as a zombie until its reaper runs.  The
        # Both private listener closures are the bounded stop witness; no
        # /proc scan or second signal is used.  The mTLS listener may lag the
        # Gateway health listener briefly during orderly shutdown.
        if _candidate_ports_closed(
            gateway_port=gateway_port,
            introspection_port=introspection_port,
        ):
            PID_FILE.unlink(missing_ok=True)
            RUN_FILE.unlink(missing_ok=True)
            return
        time.sleep(0.1)
    raise RuntimeError("candidate process did not stop")


def start(*, gateway_port: int, introspection_port: int) -> dict[str, object]:
    binding = _assert_materialized()
    # Validate the one atomically selected Candidate-Final generation before a
    # serving child is spawned.  This keeps expired or mixed credentials from
    # presenting a superficially healthy Gateway that fails all bearer calls.
    active_bundle(_mtls_root())
    ROOT.joinpath("run").mkdir(mode=0o700, exist_ok=True)
    ROOT.joinpath("logs").mkdir(mode=0o700, exist_ok=True)
    prior = _pid()
    if prior is not None and _pid_exists(prior):
        _assert_final_health(health(_gateway_port()))
        raise RuntimeError("candidate final process is already running")
    PID_FILE.unlink(missing_ok=True)
    RUN_FILE.unlink(missing_ok=True)
    _port_free("127.0.0.1", gateway_port)
    _port_free("0.0.0.0", introspection_port)
    environment = dict(os.environ)
    environment.update(
        {
            "GATEWAY_BIND_PORT": str(gateway_port),
            "INTROSPECTION_BIND_PORT": str(introspection_port),
        }
    )
    with LOG_FILE.open("ab") as log:
        process = subprocess.Popen(
            [str(PYTHON), "-u", str(LAUNCH)],
            cwd=ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    PID_FILE.write_text(str(process.pid) + "\n", encoding="ascii")
    RUN_FILE.write_text(
        json.dumps(
            {
                "binding_sha256": binding.binding_sha256,
                "gateway_port": gateway_port,
                "introspection_port": introspection_port,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            PID_FILE.unlink(missing_ok=True)
            RUN_FILE.unlink(missing_ok=True)
            raise RuntimeError("candidate final exited during start")
        try:
            report = health(gateway_port)
            _assert_final_health(report)
        except Exception:
            time.sleep(0.2)
            continue
        return report
    try:
        stop(require_healthy=False)
    except Exception:
        pass
    raise RuntimeError("candidate final health timed out")


def rotate_mtls() -> None:
    """Rotate only Candidate-Final's complete mTLS generation and restart it.

    The controller first stages and atomically publishes a fully validated
    generation while the already-loaded process remains intact, then restarts
    Candidate-Final on the same ports.  A failed replacement restores a prior
    valid pointer; a first-generation failure after stop uses the existing
    Candidate-B rollback route.  It never changes SQLite, OAuth registrations,
    or Coding Tools MCP.
    """

    if _pid() is None:
        rotate_bundle(_mtls_root())
        return
    metadata = _run_metadata()
    gateway_port = int(metadata["gateway_port"])
    introspection_port = int(metadata["introspection_port"])
    prior_generation: str | None = None
    try:
        prior_generation = active_bundle(_mtls_root()).generation
    except MTLSLifecycleError:
        pass
    stopped = False
    try:
        rotate_bundle(_mtls_root())
        stop(require_healthy=False)
        stopped = True
        report = start(
            gateway_port=gateway_port,
            introspection_port=introspection_port,
        )
        _assert_final_health(report)
    except Exception as exc:
        restored = False
        if stopped and prior_generation is not None:
            try:
                restore_generation(_mtls_root(), prior_generation)
                restored_report = start(
                    gateway_port=gateway_port,
                    introspection_port=introspection_port,
                )
                _assert_final_health(restored_report)
                restored = True
            except Exception:
                pass
        if stopped and not restored and gateway_port == PUBLIC_GATEWAY_PORT:
            try:
                _candidate_b_start_public()
            except Exception:
                pass
        raise RuntimeError("candidate final mTLS rotation failed") from exc


def stage_database() -> None:
    """Take one consistent read-only SQLite backup into this Candidate.

    Bootstrap candidates copy the retained Candidate-B database. Successor
    candidates with a sealed predecessor descriptor copy that exact verified
    Candidate-Final instead, preserving the newest durable task, DCR, OAuth,
    and authority history without opening either source database for writes.
    """

    if _pid() is not None:
        raise RuntimeError("candidate final must be stopped before database staging")
    _assert_staged_for_handoff()
    if PREDECESSOR_PATH.is_file():
        predecessor_root, _metadata = _predecessor()
        source = predecessor_root / "data" / "gateway.sqlite3"
    else:
        source = CANDIDATE_B_ROOT / "data" / "gateway.sqlite3"
    if not source.is_file():
        raise RuntimeError("candidate database source is unavailable")
    if DATABASE_PATH.exists():
        raise RuntimeError("candidate final database copy already exists")
    DATABASE_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = DATABASE_PATH.with_name(DATABASE_PATH.name + ".bootstrap-copy")
    if temporary.exists():
        raise RuntimeError("candidate final temporary database already exists")
    source_uri = source.resolve().as_uri() + "?mode=ro"
    source_connection = sqlite3.connect(source_uri, uri=True)
    target_connection = sqlite3.connect(temporary)
    try:
        source_connection.backup(target_connection)
        quick_check = target_connection.execute("PRAGMA quick_check").fetchone()
        foreign_keys = target_connection.execute("PRAGMA foreign_key_check").fetchall()
        version = target_connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    finally:
        target_connection.close()
        source_connection.close()
    if quick_check != ("ok",) or foreign_keys or version != (9,):
        temporary.unlink(missing_ok=True)
        raise RuntimeError("candidate database backup verification failed")
    os.chmod(temporary, 0o600)
    os.replace(temporary, DATABASE_PATH)
    print("CANDIDATE_FINAL_DATABASE_STAGED schema=9 quick_check=ok foreign_key_rows=0")


def _handoff_environment() -> dict[str, str]:
    # The runner executes no network listener.  Preserve only authority/
    # principal material from fixed retained protected paths and the source
    # import paths required by its deployment-only factory.
    from launch_gateway import (
        _private_sqlite_tmpdir,
        _set_fixed,
        protected_secret_environment,
    )
    environment = {
        key: value
        for key in ("LANG", "LC_ALL", "PATH", "TZ")
        if isinstance((value := os.environ.get(key)), str) and value
    }
    environment.update(protected_secret_environment())
    environment["CANDIDATE_HANDOFF_MODE"] = "provision"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    # The handoff runner initializes the same schema-9 SQLite storage under a
    # similarly reduced child environment.  Its bounded integrity reads can
    # require a temporary B-tree, so seal the identical candidate-owned
    # SQLite directory rather than falling back to the Landlock-inaccessible
    # host temporary location.
    _set_fixed(environment, "SQLITE_TMPDIR", str(_private_sqlite_tmpdir()))
    # The runner executes from the provisioner source directory, so the
    # candidate root must be an explicit first import root for its one fixed
    # ``gateway_runtime:build_candidate_handoff_runtime`` factory.  No caller
    # path is retained.
    environment["PYTHONPATH"] = os.pathsep.join(
        (str(ROOT), *(str(path) for path in _source_paths()))
    )
    return environment


def _timestamp_after(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def provision_handoff() -> None:
    """Run exactly prepare/create/issue/activate/restrict/verify once."""

    _assert_staged_for_handoff()
    if not DATABASE_PATH.is_file():
        raise RuntimeError("Candidate-B database backup must be staged first")
    if _pid() is not None:
        raise RuntimeError("candidate final must be stopped before handoff provisioning")
    runner = SOURCE_ROOT / "research" / "final-bootstrap-handoff-provisioner" / "candidate_handoff_runner.py"
    command = [
        str(PYTHON),
        "-u",
        str(runner),
        "--plan",
        str(HANDOFF_PLAN_PATH),
        "--state",
        str(HANDOFF_STATE_PATH),
        "--database",
        str(DATABASE_PATH),
        "--binding-output",
        str(HANDOFF_BINDING_PATH),
        "--runtime-context",
        "gateway_runtime:build_candidate_handoff_runtime",
        "--offsite-remote",
        OFFSITE_REMOTE_NAME,
        "--create-grant-expires-at",
        _timestamp_after(300),
        "--bootstrap-lease-expires-at",
        _timestamp_after(2700),
        "--runtime-lease-expires-at",
        _timestamp_after(2400),
    ]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=_handoff_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=90,
    )
    if completed.returncode != 0 or len(completed.stdout) > 8_192:
        raise RuntimeError("sealed candidate handoff provisioning failed")
    try:
        result = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("sealed candidate handoff result is malformed") from exc
    if (
        not isinstance(result, dict)
        or result.get("phase") != "runtime_restricted"
        or not isinstance(result.get("binding_sha256"), str)
    ):
        raise RuntimeError("sealed candidate handoff result differs")
    _assert_materialized()
    print("CANDIDATE_FINAL_HANDOFF_OK phase=runtime_restricted runtime_grants=8")


def preflight() -> None:
    binding = _assert_materialized()
    command = [
        str(PYTHON),
        "-c",
        (
            "from harness_gateway.ingress import build_gateway_wrapper_registry; "
            "from harness_gateway.tools.coding_tools_catalog import load_catalog_policy; "
            "registry=build_gateway_wrapper_registry(enable_e4=True); "
            "policy=load_catalog_policy(); "
            "assert len(registry.descriptors)==21; "
            "assert len(policy.wrappers)==16; "
            "assert policy.policy_sha256==%r; "
            "print('SOURCE_PREFLIGHT_OK descriptors=21 wrappers=16')"
        )
        % EXPECTED_POLICY_SHA256,
    ]
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(str(path) for path in _source_paths())
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0 or completed.stdout.strip() != b"SOURCE_PREFLIGHT_OK descriptors=21 wrappers=16":
        raise RuntimeError("candidate final source preflight failed")
    print("CANDIDATE_FINAL_PREFLIGHT_OK binding=" + binding.binding_sha256)


def cors_and_discovery() -> None:
    gateway_port = _gateway_port()
    connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=10)
    connection.request(
        "OPTIONS",
        "/mcp",
        headers={
            "Origin": "https://chatgpt.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type,mcp-method,mcp-protocol-version",
        },
    )
    response = connection.getresponse()
    headers = {key.lower(): value for key, value in response.getheaders()}
    response.read()
    connection.close()
    if response.status != 204 or headers.get("access-control-allow-origin") != "https://chatgpt.com":
        raise RuntimeError("candidate final CORS preflight differs")
    authorization_status, _headers, authorization_body = _request(
        f"http://127.0.0.1:{gateway_port}/.well-known/oauth-authorization-server"
    )
    protected_status, _headers, protected_body = _request(
        f"http://127.0.0.1:{gateway_port}/.well-known/oauth-protected-resource/mcp"
    )
    authorization = json.loads(authorization_body.decode("utf-8"))
    protected = json.loads(protected_body.decode("utf-8"))
    resource_scopes = [
        "coding.mutate",
        "coding.read",
        "coding.session",
        "harness.read",
        "harness.task.create",
        "harness.write",
    ]
    authorization_scopes = resource_scopes + ["offline_access"]
    if (
        authorization_status != 200
        or protected_status != 200
        or authorization.get("scopes_supported") != authorization_scopes
        or protected.get("scopes_supported") != resource_scopes
    ):
        raise RuntimeError("candidate final OAuth discovery differs")
    print(
        "CANDIDATE_FINAL_CORS_DISCOVERY_OK resource_scopes="
        + ",".join(resource_scopes)
        + " oauth_marker=offline_access"
    )


def unauthenticated_mcp() -> None:
    gateway_port = _gateway_port()
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "candidate-final-verifier", "version": "1"},
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            },
            "capabilities": {},
            "clientInfo": {"name": "candidate-final-verifier", "version": "1"},
            "protocolVersion": "2026-07-28",
        },
    }
    status, headers, body = _json_request(
        f"http://127.0.0.1:{gateway_port}/mcp",
        request,
        headers={
            "Authorization": "Bearer invalid",
            "Mcp-Method": "initialize",
            "MCP-Protocol-Version": "2026-07-28",
            "Origin": "https://chatgpt.com",
        },
    )
    if status != 401 or "resource_metadata=" not in headers.get("www-authenticate", ""):
        raise RuntimeError("candidate final invalid bearer path differs")
    if body.get("error") != "ingress_unauthenticated":
        raise RuntimeError("candidate final invalid bearer body differs")
    print("CANDIDATE_FINAL_UNAUTHENTICATED_MCP_OK status=401")


def storage_check() -> None:
    """Read-only storage integrity and durable-DCR-table check."""

    _assert_materialized()
    connection = sqlite3.connect(DATABASE_PATH.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        quick_check = connection.execute("PRAGMA quick_check").fetchone()
        foreign_keys = connection.execute("PRAGMA foreign_key_check").fetchall()
        version = connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
        dcr_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='gateway_downstream_oauth_client_registrations'"
        ).fetchone()
    finally:
        connection.close()
    if quick_check != ("ok",) or foreign_keys or version != (9,) or dcr_table != (1,):
        raise RuntimeError("candidate final storage fingerprint differs")
    print("CANDIDATE_FINAL_STORAGE_OK schema=9 quick_check=ok foreign_key_rows=0 dcr_table=present")


def _authorization_response(
    *, gateway_port: int, client_id: str, redirect_uri: str
) -> tuple[int, dict[str, str], bytes]:
    query = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "code_challenge": "A" * 43,
            "code_challenge_method": "S256",
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": (
                "coding.mutate coding.read coding.session harness.read "
                "harness.task.create harness.write"
            ),
            "state": "candidate-final-restart-verifier",
        }
    )
    connection = http.client.HTTPConnection(
        "127.0.0.1",
        gateway_port,
        timeout=OAUTH_RESTART_RESPONSE_TIMEOUT_SECONDS,
    )
    try:
        connection.request("GET", f"/oauth/authorize?{query}")
        response = connection.getresponse()
        body = response.read(65_537)
        if len(body) > 65_536:
            raise RuntimeError("candidate response exceeds verification bound")
        return (
            response.status,
            {key.lower(): value for key, value in response.headers.items()},
            body,
        )
    finally:
        connection.close()


def oauth_restart() -> None:
    """Bounded DCR persistence check on the private canary only.

    It registers a non-secret disposable loopback redirect, restarts only the
    final canary, then proves the registered redirect still authorizes while a
    different redirect is rejected.  Neither a token nor a client identifier is
    printed or persisted by this controller.
    """

    gateway_port = _gateway_port()
    if gateway_port != CANARY_GATEWAY_PORT:
        raise RuntimeError("DCR restart verification is limited to the final canary")
    _assert_final_health(health(gateway_port))
    redirect_uri = "http://127.0.0.1:38461/candidate-final-dcr"
    registration = {
        "client_name": "candidate-final-restart-verifier",
        "grant_types": ["authorization_code"],
        "redirect_uris": [redirect_uri],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    status, _headers, response = _json_request(
        f"http://127.0.0.1:{gateway_port}/oauth/register", registration
    )
    client_id = response.get("client_id")
    if status != 201 or not isinstance(client_id, str) or not client_id:
        raise RuntimeError("candidate final DCR registration differs")
    stop()
    started = start(
        gateway_port=CANARY_GATEWAY_PORT,
        introspection_port=CANARY_INTROSPECTION_PORT,
    )
    _assert_final_health(started)
    registered_status, registered_headers, _registered_body = _authorization_response(
        gateway_port=CANARY_GATEWAY_PORT,
        client_id=client_id,
        redirect_uri=redirect_uri,
    )
    if (
        registered_status != 302
        or not registered_headers.get("location", "").startswith(
            UPSTREAM_AUTHORIZATION_PREFIX
        )
    ):
        raise RuntimeError("candidate final registered DCR redirect did not persist")
    rejected_status, _rejected_headers, _rejected_body = _authorization_response(
        gateway_port=CANARY_GATEWAY_PORT,
        client_id=client_id,
        redirect_uri="http://127.0.0.1:38461/candidate-final-unregistered",
    )
    if rejected_status != 400:
        raise RuntimeError("candidate final unregistered DCR redirect was accepted")
    print("CANDIDATE_FINAL_OAUTH_RESTART_OK dcr=201 registered=persisted unregistered=400")


def failure_isolation() -> None:
    """Prove a deliberately conflicting Final launch leaves public B healthy."""

    if _pid() is not None:
        raise RuntimeError("failure isolation requires Candidate-Final stopped")
    before = _candidate_b_health()
    environment = {
        key: value
        for key in ("LANG", "LC_ALL", "PATH", "TZ")
        if isinstance((value := os.environ.get(key)), str) and value
    }
    # A sealed-value conflict is rejected before a listener is created.  This
    # runs no Coding Tools action and does not open Candidate B's database.
    environment["PUBLIC_ORIGIN"] = "https://candidate-final-invalid.example"
    completed = subprocess.run(
        [str(PYTHON), "-u", str(LAUNCH)],
        cwd=ROOT,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=30,
    )
    if completed.returncode == 0 or len(completed.stdout) > 8_192:
        raise RuntimeError("deliberately conflicting final launch did not fail closed")
    after = _candidate_b_health()
    fingerprint = (
        "authority_ready",
        "catalog_lock_sha256",
        "database_reachable",
        "database_schema_version",
        "enable_e4",
        "status",
    )
    if {key: before.get(key) for key in fingerprint} != {
        key: after.get(key) for key in fingerprint
    }:
        raise RuntimeError("Candidate-B public fingerprint changed during final failure")
    print("CANDIDATE_FINAL_FAILURE_ISOLATION_OK candidate=failed_closed public_route=candidate-b")


def _assert_candidate_b_health(report: dict[str, object]) -> None:
    expected = {
        "authority_ready": True,
        "catalog_lock_sha256": KNOWN_GOOD_CANDIDATE_B_LOCK_SHA256,
        "database_reachable": True,
        "database_schema_version": 9,
        "enable_e4": True,
        "status": "ok",
    }
    if {key: report.get(key) for key in expected} != expected:
        raise RuntimeError("known-good Candidate-B health fingerprint differs")


def _candidate_b_health(port: int = PUBLIC_GATEWAY_PORT) -> dict[str, object]:
    report = health(port)
    _assert_candidate_b_health(report)
    return report


def _candidate_b_owner() -> tuple[int, int, int] | None:
    """Return one exactly witnessed Candidate-B process owner, if recorded."""

    pid_present = CANDIDATE_B_PID_FILE.is_file()
    run_present = CANDIDATE_B_RUN_FILE.is_file()
    if not pid_present and not run_present:
        return None
    if pid_present != run_present:
        raise RuntimeError("Candidate-B owner metadata is incomplete")
    try:
        pid_text = CANDIDATE_B_PID_FILE.read_text(encoding="ascii").strip()
        run = json.loads(CANDIDATE_B_RUN_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("Candidate-B owner metadata is invalid") from exc
    if not pid_text.isdecimal() or not isinstance(run, dict) or set(run) != {
        "gateway_port",
        "introspection_port",
    }:
        raise RuntimeError("Candidate-B owner metadata differs")
    gateway_port = run.get("gateway_port")
    introspection_port = run.get("introspection_port")
    if (
        isinstance(gateway_port, bool)
        or not isinstance(gateway_port, int)
        or isinstance(introspection_port, bool)
        or not isinstance(introspection_port, int)
        or (gateway_port, introspection_port)
        not in {
            (CANDIDATE_B_CANARY_GATEWAY_PORT, CANDIDATE_B_CANARY_INTROSPECTION_PORT),
            (PUBLIC_GATEWAY_PORT, PUBLIC_INTROSPECTION_PORT),
        }
    ):
        raise RuntimeError("Candidate-B owner ports differ")
    pid = int(pid_text)
    try:
        log = CANDIDATE_B_LOG_FILE.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise RuntimeError("Candidate-B owner log is unavailable") from exc
    if (
        f"Started server process [{pid}]" not in log
        or f"Uvicorn running on http://127.0.0.1:{gateway_port}" not in log
    ):
        raise RuntimeError("Candidate-B owner log witness differs")
    return pid, gateway_port, introspection_port


def _candidate_b_stop_degraded_owner(
    owner: tuple[int, int, int], *, response: tuple[int, dict[str, str], bytes] | None = None
) -> None:
    """Stop only an exactly witnessed Candidate-B owner returning bounded 503."""

    pid, gateway_port, introspection_port = owner
    if not _pid_exists(pid):
        return
    if response is None:
        response = _request(
            f"http://127.0.0.1:{gateway_port}/healthz",
            timeout=CANDIDATE_HEALTH_RESPONSE_TIMEOUT_SECONDS,
        )
    status, _headers, body = response
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("Candidate-B degraded health is malformed") from exc
    if status != 503 or value != {"error": "temporarily_unavailable"}:
        raise RuntimeError("Candidate-B owner is not the exact degraded state")
    _candidate_b_discovery(gateway_port)
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _candidate_ports_closed(
            gateway_port=gateway_port,
            introspection_port=introspection_port,
        ):
            CANDIDATE_B_PID_FILE.unlink(missing_ok=True)
            CANDIDATE_B_RUN_FILE.unlink(missing_ok=True)
            return
        time.sleep(0.1)
    raise RuntimeError("degraded Candidate-B listeners did not close")


def _candidate_b_discovery(port: int) -> None:
    """Require the exact non-secret Candidate-B OAuth identity before rescue."""

    authorization_status, _headers, authorization_body = _request(
        f"http://127.0.0.1:{port}/.well-known/oauth-authorization-server"
    )
    protected_status, _headers, protected_body = _request(
        f"http://127.0.0.1:{port}/.well-known/oauth-protected-resource/mcp"
    )
    try:
        authorization = json.loads(authorization_body.decode("utf-8"))
        protected = json.loads(protected_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("Candidate-B OAuth discovery is malformed") from exc
    scopes = list(CANDIDATE_B_SCOPES)
    if (
        authorization_status != 200
        or protected_status != 200
        or not isinstance(authorization, dict)
        or not isinstance(protected, dict)
        or authorization.get("issuer") != PUBLIC_ORIGIN
        or authorization.get("authorization_endpoint")
        != f"{PUBLIC_ORIGIN}/oauth/authorize"
        or authorization.get("registration_endpoint")
        != f"{PUBLIC_ORIGIN}/oauth/register"
        or authorization.get("token_endpoint") != f"{PUBLIC_ORIGIN}/oauth/token"
        or authorization.get("scopes_supported") != scopes
        or protected.get("resource") != f"{PUBLIC_ORIGIN}/mcp"
        or protected.get("authorization_servers") != [PUBLIC_ORIGIN]
        or protected.get("scopes_supported") != scopes
    ):
        raise RuntimeError("Candidate-B OAuth discovery fingerprint differs")


def _candidate_b_start_public() -> None:
    """Ensure Candidate-B owns the public route, replacing only exact degraded state."""

    owner = _candidate_b_owner()
    if owner is not None:
        pid, gateway_port, _introspection_port = owner
        if _pid_exists(pid):
            response = _request(
                f"http://127.0.0.1:{gateway_port}/healthz",
                timeout=CANDIDATE_HEALTH_RESPONSE_TIMEOUT_SECONDS,
            )
            status, _headers, body = response
            if status == 200:
                try:
                    report = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise RuntimeError("Candidate-B health is malformed") from exc
                if not isinstance(report, dict):
                    raise RuntimeError("Candidate-B health is malformed")
                _assert_candidate_b_health(report)
                if gateway_port == PUBLIC_GATEWAY_PORT:
                    return
                _candidate_b_control("stop")
            else:
                _candidate_b_stop_degraded_owner(owner, response=response)
    _candidate_b_control("start-public")
    _candidate_b_health()


def _candidate_b_control(command: str) -> None:
    control = CANDIDATE_B_ROOT / "candidate_control.py"
    if not control.is_file():
        raise RuntimeError("known-good Candidate-B control is unavailable")
    completed = subprocess.run(
        [str(PYTHON), str(control), command],
        cwd=CANDIDATE_B_ROOT,
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=45,
    )
    if completed.returncode != 0:
        raise RuntimeError("known-good Candidate-B control failed")


def _predecessor_control(root: Path, command: str) -> None:
    control = root / "candidate_control.py"
    if not control.is_file() or command not in {"health", "stop"}:
        raise RuntimeError("Candidate-Final predecessor control is unavailable")
    completed = subprocess.run(
        [str(PYTHON), str(control), command],
        cwd=root,
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=45,
    )
    if completed.returncode != 0:
        raise RuntimeError("Candidate-Final predecessor control failed")


def _predecessor_start_public(root: Path) -> None:
    """Start an exact sealed predecessor on its fixed public ports."""

    code = (
        "import candidate_control as c; "
        "r=c.start(gateway_port=c.PUBLIC_GATEWAY_PORT, "
        "introspection_port=c.PUBLIC_INTROSPECTION_PORT); "
        "c._assert_final_health(r)"
    )
    completed = subprocess.run(
        [str(PYTHON), "-c", code],
        cwd=root,
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=45,
    )
    if completed.returncode != 0:
        raise RuntimeError("Candidate-Final predecessor restart failed")


def promote_successor() -> None:
    """Promote Gateway and its exact-workspace CTM backend as one generation."""

    if _gateway_port() == PUBLIC_GATEWAY_PORT:
        raise RuntimeError("candidate successor is already on the public port")
    _assert_final_health(health(_gateway_port()))
    predecessor_root, _metadata = _predecessor()
    _predecessor_control(predecessor_root, "health")
    _ctm_backend_health(predecessor_root)
    stop()
    _predecessor_control(predecessor_root, "stop")
    predecessor_ctm_stopped = False
    successor_ctm_started = False
    try:
        _ctm_backend_stop(predecessor_root)
        predecessor_ctm_stopped = True
        _ctm_backend_start(ROOT)
        successor_ctm_started = True
        _ctm_backend_health(ROOT)
        promoted = start(
            gateway_port=PUBLIC_GATEWAY_PORT,
            introspection_port=PUBLIC_INTROSPECTION_PORT,
        )
        _assert_final_health(promoted)
    except Exception as exc:
        try:
            stop(require_healthy=False)
        except Exception:
            pass
        if successor_ctm_started:
            try:
                _ctm_backend_stop(ROOT, require_healthy=False)
            except Exception:
                pass
        try:
            if predecessor_ctm_stopped:
                _ctm_backend_start(predecessor_root)
            _ctm_backend_health(predecessor_root)
            _predecessor_start_public(predecessor_root)
            _predecessor_control(predecessor_root, "health")
        except Exception:
            try:
                _candidate_b_start_public()
            except Exception:
                pass
        raise RuntimeError("candidate successor promotion failed; predecessor recovery attempted") from exc
    print("CANDIDATE_FINAL_SUCCESSOR_PROMOTED schema=9 enable_e4=true")


def rollback_successor() -> None:
    """Return Gateway and CTM backend to the exact sealed predecessor."""

    predecessor_root, _metadata = _predecessor()
    if _pid() is None or _gateway_port() != PUBLIC_GATEWAY_PORT:
        raise RuntimeError("successor rollback requires the promoted public route")
    _assert_final_health(health(PUBLIC_GATEWAY_PORT))
    _ctm_backend_health(ROOT)
    stop(require_healthy=False)
    successor_ctm_stopped = False
    try:
        _ctm_backend_stop(ROOT)
        successor_ctm_stopped = True
        _ctm_backend_start(predecessor_root)
        _ctm_backend_health(predecessor_root)
        _predecessor_start_public(predecessor_root)
        _predecessor_control(predecessor_root, "health")
    except Exception as exc:
        if successor_ctm_stopped:
            try:
                _ctm_backend_stop(predecessor_root, require_healthy=False)
            except Exception:
                pass
            try:
                _ctm_backend_start(ROOT)
                _ctm_backend_health(ROOT)
                restored = start(
                    gateway_port=PUBLIC_GATEWAY_PORT,
                    introspection_port=PUBLIC_INTROSPECTION_PORT,
                )
                _assert_final_health(restored)
            except Exception:
                pass
        try:
            _candidate_b_start_public()
        except Exception:
            pass
        raise RuntimeError("candidate successor rollback failed; Candidate-B recovery attempted") from exc
    print("CANDIDATE_FINAL_SUCCESSOR_ROLLBACK_OK route=predecessor")


def promote() -> None:
    canary_port = _gateway_port()
    if canary_port == PUBLIC_GATEWAY_PORT:
        raise RuntimeError("candidate final is already on the public port")
    _assert_final_health(health(canary_port))
    _candidate_b_health()
    stop()
    _candidate_b_control("stop")
    try:
        promoted = start(
            gateway_port=PUBLIC_GATEWAY_PORT,
            introspection_port=PUBLIC_INTROSPECTION_PORT,
        )
        _assert_final_health(promoted)
    except Exception as exc:
        # If the new public process started but failed its health fingerprint,
        # close only the PID/port recorded by this candidate before restoring
        # Candidate B.  A failed candidate must never strand the public port.
        try:
            stop(require_healthy=False)
        except Exception:
            pass
        _candidate_b_start_public()
        raise RuntimeError("candidate final promotion failed; Candidate-B restored") from exc
    print("CANDIDATE_FINAL_PROMOTED schema=9 enable_e4=true")


def rollback() -> None:
    """Return only to the existing Candidate-B known-good route."""

    try:
        _candidate_b_health()
    except Exception:
        pass
    else:
        if _pid() is not None:
            raise RuntimeError("Candidate-B and Candidate-Final cannot both own the public route")
        print("CANDIDATE_FINAL_ROLLBACK_OK route=candidate-b")
        return
    if _pid() is None or _gateway_port() != PUBLIC_GATEWAY_PORT:
        raise RuntimeError("rollback requires the promoted Candidate-Final route")
    stop(require_healthy=False)
    _candidate_b_start_public()
    print("CANDIDATE_FINAL_ROLLBACK_OK route=candidate-b")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        choices=(
            "stage-database",
            "provision-handoff",
            "preflight",
            "start",
            "stop",
            "health",
            "canary",
            "cors-discovery",
            "unauthenticated-mcp",
            "storage-check",
            "oauth-restart",
            "failure-isolation",
            "promote",
            "rollback",
            "promote-successor",
            "rollback-successor",
            "rotate-mtls",
        ),
    )
    args = parser.parse_args()
    if args.command == "stage-database":
        stage_database()
    elif args.command == "provision-handoff":
        provision_handoff()
    elif args.command == "preflight":
        preflight()
    elif args.command == "start":
        report = start(
            gateway_port=CANARY_GATEWAY_PORT,
            introspection_port=CANARY_INTROSPECTION_PORT,
        )
        _assert_final_health(report)
        print("CANDIDATE_FINAL_STARTED mode=canary")
    elif args.command == "stop":
        stop()
        print("CANDIDATE_FINAL_STOPPED=1")
    elif args.command == "health":
        _assert_final_health(health(_gateway_port()))
        print("CANDIDATE_FINAL_HEALTH_OK")
    elif args.command == "canary":
        report = start(
            gateway_port=CANARY_GATEWAY_PORT,
            introspection_port=CANARY_INTROSPECTION_PORT,
        )
        _assert_final_health(report)
        print("CANDIDATE_FINAL_CANARY_OK schema=9 enable_e4=true")
    elif args.command == "cors-discovery":
        cors_and_discovery()
    elif args.command == "unauthenticated-mcp":
        unauthenticated_mcp()
    elif args.command == "storage-check":
        storage_check()
    elif args.command == "oauth-restart":
        oauth_restart()
    elif args.command == "failure-isolation":
        failure_isolation()
    elif args.command == "promote":
        promote()
    elif args.command == "rollback":
        rollback()
    elif args.command == "promote-successor":
        promote_successor()
    elif args.command == "rollback-successor":
        rollback_successor()
    elif args.command == "rotate-mtls":
        rotate_mtls()
        print("CANDIDATE_FINAL_MTLS_ROTATED=1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
