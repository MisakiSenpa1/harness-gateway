"""Fail-closed launcher for one sealed Candidate-Final directory.

The launcher does not clone source, copy a database, manufacture a task, or
perform an authority transition.  Those finite preparation operations belong
to the deployment owner.  It consumes only a materialized final source archive,
the copied Candidate-B SQLite database, and the no-overwrite handoff binding.

The two existing HMAC values are read only from the retained protected
Candidate-B key files while this process is alive.  The values are neither
printed, written, copied into an artifact, nor accepted from an arbitrary
environment path.  They are placed only in the exec-child environment that the
retained runtime already consumes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import stat
import sys
from pathlib import Path

from mtls_lifecycle import active_bundle


ROOT = Path(__file__).resolve().parent
E5_ROOT = ROOT.parent
SOURCE_ROOT = ROOT / "source"
BINDING_PATH = ROOT / "handoff-binding.json"
SOURCE_COMMIT_PATH = SOURCE_ROOT / "SOURCE_COMMIT"
CATALOG_LOCK_PATH = ROOT / "catalog" / "coding-tools-vps.catalog.observed.json"
DATABASE_PATH = ROOT / "data" / "gateway.sqlite3"
PRESERVED_RUNTIME_PATH = E5_ROOT / "gateway_runtime.py"
PYTHON = E5_ROOT / "venv" / "bin" / "python"
PUBLIC_ORIGIN = "https://harness.oceanode.space"
INTROSPECTION_HOST = "74-222-12-220.sslip.io"
EXPECTED_POLICY_SHA256 = "e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717"
EXPECTED_CATALOG_LOCK_SHA256 = "3cae38c561667c194f1be4575636e0463562b899277ecd1d286721c2dc15cab3"
EXPECTED_CATALOG_SHA256 = "82613e68636da2669b2fd4398440ce1a5c211282aec5696d80ae865661c285c8"

# Fixed Candidate-B protected file locations.  These are intentionally not
# configurable through a parameter, plan, binding, or environment path.
PROTECTED_SECRET_PATHS = {
    "AUTHORITY_HMAC_KEY_B64": E5_ROOT / "data" / "authority-hmac.key",
    "GATEWAY_PRINCIPAL_HMAC_KEY_B64": E5_ROOT / "data" / "principal-hmac.key",
}


def _port(name: str, default: int) -> str:
    value = os.environ.get(name, str(default))
    if not value.isascii() or not value.isdecimal() or not 1024 <= int(value) <= 65535:
        raise RuntimeError(name + " must be an integer from 1024 through 65535")
    return str(int(value))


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
        paths[2] / "candidate_handoff_runner.py",
    )
    if any(not path.is_file() for path in required):
        raise RuntimeError("final source archive deployment modules are unavailable")
    return paths


def _load_binding() -> object:
    source_paths = _source_paths()
    for path in reversed(source_paths):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    from handoff_binding import HandoffBindingError, load_handoff_binding, verify_deployed_workspace

    try:
        binding = load_handoff_binding(BINDING_PATH)
        verify_deployed_workspace(binding)
    except HandoffBindingError as exc:
        raise RuntimeError("sealed handoff binding verification failed") from exc
    try:
        source_commit = SOURCE_COMMIT_PATH.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise RuntimeError("final source archive commit marker is unavailable") from exc
    if (
        re.fullmatch(r"[0-9a-f]{40}", source_commit) is None
        or binding.candidate_id != ROOT.name
        or ROOT.name != "candidate-final-" + binding.gateway_source_commit[:7]
        or source_commit != binding.gateway_source_commit
        or binding.policy_sha256 != EXPECTED_POLICY_SHA256
        or binding.catalog_lock_sha256 != EXPECTED_CATALOG_LOCK_SHA256
        or binding.catalog_sha256 != EXPECTED_CATALOG_SHA256
        or binding.public_tool_count != 21
        or binding.runtime_required_grants_count != 8
    ):
        raise RuntimeError("final source archive differs from sealed handoff")
    try:
        lock = CATALOG_LOCK_PATH.read_bytes()
    except OSError as exc:
        raise RuntimeError("regenerated observed catalog lock is unavailable") from exc
    if hashlib.sha256(lock).hexdigest() != EXPECTED_CATALOG_LOCK_SHA256:
        raise RuntimeError("regenerated observed catalog lock digest differs")
    return binding


def _read_protected_secret(name: str) -> str:
    """Read one fixed private key file into process memory without disclosure.

    A file-descriptor read with no-follow, regular-file, and private-mode
    checks prevents an arbitrary replacement path.  An inherited value is
    accepted only when it exactly equals the retained material; it cannot be a
    source of authority or silently diverge from Candidate B.
    """

    path = PROTECTED_SECRET_PATHS.get(name)
    if path is None:
        raise RuntimeError("required deployment material is unavailable")
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("required deployment material is unavailable") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or (
            os.name != "nt" and metadata.st_mode & 0o077
        ):
            raise RuntimeError("required deployment material is unavailable")
        raw = os.read(descriptor, 33)
    finally:
        os.close(descriptor)
    if len(raw) != 32:
        raise RuntimeError("required deployment material is unavailable")
    # Candidate B stores raw 32-byte material.  The retained runtime consumes
    # its URL-safe, unpadded Base64 form only in the ephemeral child
    # environment.  The raw bytes never leave this function's process memory.
    value = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    inherited = os.environ.get(name)
    if inherited is not None and not hmac.compare_digest(inherited, value):
        raise RuntimeError(name + " conflicts with retained protected material")
    return value


def protected_secret_environment() -> dict[str, str]:
    """Return secret values only for an ephemeral child environment.

    The mapping is never logged or serialized.  It permits the retained
    runtime's environment-only contract while preserving Candidate B's fixed
    protected-at-rest authority material.
    """

    return {name: _read_protected_secret(name) for name in PROTECTED_SECRET_PATHS}


def _set_fixed(environment: dict[str, str], name: str, value: str) -> None:
    inherited = os.environ.get(name)
    if inherited is not None and inherited != value:
        raise RuntimeError(name + " conflicts with the sealed candidate")
    environment[name] = value


def _required_file(path: Path, label: str) -> Path:
    if not path.is_file():
        raise RuntimeError(label + " is unavailable")
    return path


def _private_sqlite_tmpdir() -> Path:
    """Return the candidate-owned writable directory for SQLite temp files.

    The restricted serving child deliberately drops the executor's inherited
    temporary-directory variables.  Under Landlock, SQLite must therefore use
    a directory inside the already-private candidate runtime tree for bounded
    temporary tables used during schema readiness.  ``candidate_control``
    creates ``run`` before invoking this launcher; a missing or redirected
    directory fails closed instead of falling back to a host-global location.
    """

    candidate_root = ROOT.resolve()
    runtime_dir = ROOT / "run"
    try:
        resolved = runtime_dir.resolve(strict=True)
    except OSError as exc:
        raise RuntimeError("candidate private runtime directory is unavailable") from exc
    if not resolved.is_dir() or resolved.parent != candidate_root:
        raise RuntimeError("candidate private runtime directory is unavailable")
    return resolved


def launch_environment() -> dict[str, str]:
    binding = _load_binding()
    if not DATABASE_PATH.is_file():
        raise RuntimeError("preprovisioned Candidate-B database copy is unavailable")
    _required_file(PRESERVED_RUNTIME_PATH, "preserved Gateway runtime")
    _required_file(PYTHON, "isolated Python runtime")
    # Candidate-Final owns its complete mTLS generation.  The active pointer is
    # atomically published only after the CA, server and client material has
    # been validated as one generation, so a serving child never sees a mixed
    # certificate set or relies on Candidate-B's expired compatibility files.
    bundle = active_bundle(ROOT / "data" / "mtls", expected_host=INTROSPECTION_HOST)
    certificate_paths = {
        name: Path(value) for name, value in bundle.certificate_environment().items()
    }
    for name, path in certificate_paths.items():
        _required_file(path, name)

    # Keep only interpreter locale/path and the two protected authority inputs.
    # No caller bearer, proxy, or unrelated inherited credential is carried
    # into the serving child process.
    environment = {
        key: value
        for key in ("LANG", "LC_ALL", "PATH", "TZ")
        if isinstance((value := os.environ.get(key)), str) and value
    }
    environment.update(protected_secret_environment())
    gateway_port = _port("GATEWAY_BIND_PORT", 28667)
    introspection_port = _port("INTROSPECTION_BIND_PORT", 28544)
    sealed = {
        "CATALOG_LOCK_PATH": str(CATALOG_LOCK_PATH),
        "DATABASE_PATH": str(DATABASE_PATH),
        "GATEWAY_ALLOWED_ORIGINS": "https://chat.openai.com,https://chatgpt.com",
        "GATEWAY_BIND_HOST": "127.0.0.1",
        "GATEWAY_BIND_PORT": gateway_port,
        "GATEWAY_PROJECT_ID": binding.gateway_project_id,
        "GATEWAY_TASK_ID": binding.task_id,
        "GATEWAY_WORKSPACE_ROOT_ID": binding.workspace_root_id,
        "INTROSPECTION_BIND_HOST": "0.0.0.0",
        "INTROSPECTION_BIND_PORT": introspection_port,
        "INTROSPECTION_URI": f"https://{INTROSPECTION_HOST}:{introspection_port}/introspect",
        "INTROSPECTION_MTLS_NOT_AFTER_EPOCH": str(bundle.expires_at_epoch),
        "INTROSPECTION_MTLS_GENERATION": bundle.generation,
        "MCP_PATH": "/mcp",
        "OAUTH_ALLOWED_REDIRECT_HOSTS": "127.0.0.1,chat.openai.com,chatgpt.com,localhost",
        "PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        "PYTHONDONTWRITEBYTECODE": "1",
        "SQLITE_TMPDIR": str(_private_sqlite_tmpdir()),
        "WORKSPACE_ROOT": binding.workspace_root,
    }
    sealed.update({name: str(path) for name, path in certificate_paths.items()})
    for name, value in sealed.items():
        _set_fixed(environment, name, value)
    source_paths = _source_paths()
    environment["PYTHONPATH"] = os.pathsep.join(str(path) for path in source_paths)
    return environment


def main() -> int:
    environment = launch_environment()
    os.execve(
        PYTHON,
        [str(PYTHON), "-u", str(ROOT / "gateway_runtime.py")],
        environment,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
