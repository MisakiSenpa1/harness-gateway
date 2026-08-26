from __future__ import annotations

import importlib.util
import os
import sqlite3
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


_MODULE_PATH = Path(__file__).with_name("launch_gateway.py")
_CONTROL_PATH = Path(__file__).with_name("candidate_control.py")


def _load_launcher() -> object:
    spec = importlib.util.spec_from_file_location("test_launch_gateway_module", _MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("launcher test module is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_control() -> object:
    source_directory = str(_CONTROL_PATH.parent)
    if source_directory not in sys.path:
        sys.path.insert(0, source_directory)
    spec = importlib.util.spec_from_file_location("test_candidate_control_module", _CONTROL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("candidate control test module is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LaunchGatewayTests(unittest.TestCase):
    def test_private_sqlite_tmpdir_is_the_direct_candidate_run_directory(self) -> None:
        launcher = _load_launcher()
        original_root = launcher.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "candidate-final-test"
                runtime_dir = root / "run"
                runtime_dir.mkdir(parents=True)
                launcher.ROOT = root
                self.assertEqual(runtime_dir.resolve(), launcher._private_sqlite_tmpdir())
        finally:
            launcher.ROOT = original_root

    def test_private_sqlite_tmpdir_fails_closed_when_the_run_directory_is_missing(self) -> None:
        launcher = _load_launcher()
        original_root = launcher.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                launcher.ROOT = Path(temporary) / "candidate-final-test"
                with self.assertRaisesRegex(RuntimeError, "private runtime directory"):
                    launcher._private_sqlite_tmpdir()
        finally:
            launcher.ROOT = original_root

    def test_launch_environment_seals_sqlite_tmpdir_and_rejects_a_conflict(self) -> None:
        launcher = _load_launcher()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "candidate-final-test"
            e5_root = Path(temporary) / "e5"
            runtime_dir = root / "run"
            runtime_dir.mkdir(parents=True)
            database = root / "data" / "gateway.sqlite3"
            database.parent.mkdir()
            database.touch()
            preserved_runtime = e5_root / "gateway_runtime.py"
            interpreter = e5_root / "venv" / "bin" / "python"
            preserved_runtime.parent.mkdir(parents=True)
            interpreter.parent.mkdir(parents=True)
            preserved_runtime.touch()
            interpreter.touch()
            catalog_lock = root / "catalog" / "lock.json"
            catalog_lock.parent.mkdir()
            catalog_lock.touch()
            certificate_paths = {}
            for environment_name, name in (
                ("INTROSPECTION_CA_CERT", "ca.pem"),
                ("INTROSPECTION_CLIENT_CERT", "client.pem"),
                ("INTROSPECTION_CLIENT_KEY", "client.key"),
                ("INTROSPECTION_SERVER_CERT", "server.pem"),
                ("INTROSPECTION_SERVER_KEY", "server.key"),
            ):
                certificate = root / "data" / "mtls-test" / name
                certificate.parent.mkdir(parents=True, exist_ok=True)
                certificate.touch()
                certificate_paths[environment_name] = str(certificate)
            bundle = SimpleNamespace(
                generation="mtls-test",
                expires_at_epoch=2_000_000_000,
                certificate_environment=lambda: certificate_paths,
            )
            source_paths = (root / "source-a", root / "source-b", root / "source-c")
            binding = SimpleNamespace(
                gateway_project_id="project",
                task_id="11111111-1111-4111-8111-111111111111",
                workspace_root_id="workspace",
                workspace_root="/srv/chatgpt-mcp-workspace/handoff",
            )
            with (
                mock.patch.object(launcher, "ROOT", root),
                mock.patch.object(launcher, "E5_ROOT", e5_root),
                mock.patch.object(launcher, "DATABASE_PATH", database),
                mock.patch.object(launcher, "CATALOG_LOCK_PATH", catalog_lock),
                mock.patch.object(launcher, "PRESERVED_RUNTIME_PATH", preserved_runtime),
                mock.patch.object(launcher, "PYTHON", interpreter),
                mock.patch.object(launcher, "_load_binding", return_value=binding),
                mock.patch.object(launcher, "active_bundle", return_value=bundle),
                mock.patch.object(
                    launcher,
                    "protected_secret_environment",
                    return_value={"AUTHORITY_HMAC_KEY_B64": "test", "GATEWAY_PRINCIPAL_HMAC_KEY_B64": "test"},
                ),
                mock.patch.object(launcher, "_source_paths", return_value=source_paths),
                mock.patch.dict(
                    os.environ,
                    {"LANG": "C", "TMPDIR": "/caller/tmp"},
                    clear=True,
                ),
            ):
                environment = launcher.launch_environment()
                with mock.patch.dict(os.environ, {"SQLITE_TMPDIR": "/caller/sqlite"}):
                    with self.assertRaisesRegex(RuntimeError, "SQLITE_TMPDIR conflicts"):
                        launcher.launch_environment()
        self.assertEqual(str(runtime_dir.resolve()), environment["SQLITE_TMPDIR"])
        self.assertNotIn("TMPDIR", environment)


class CandidateControlTests(unittest.TestCase):
    def test_provision_handoff_requires_the_github_offsite_remote(self) -> None:
        control = _load_control()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "gateway.sqlite3"
            database.touch()
            completed = SimpleNamespace(
                returncode=0,
                stdout=(
                    b'{"phase":"runtime_restricted","binding_sha256":"'
                    + b"f" * 64
                    + b'"}\n'
                ),
            )
            with (
                mock.patch.object(control, "DATABASE_PATH", database),
                mock.patch.object(control, "HANDOFF_PLAN_PATH", root / "plan.json"),
                mock.patch.object(control, "HANDOFF_STATE_PATH", root / "state.json"),
                mock.patch.object(control, "HANDOFF_BINDING_PATH", root / "binding.json"),
                mock.patch.object(control, "_assert_staged_for_handoff"),
                mock.patch.object(control, "_pid", return_value=None),
                mock.patch.object(control, "_handoff_environment", return_value={}),
                mock.patch.object(control, "_assert_materialized", return_value=object()),
                mock.patch.object(control.subprocess, "run", return_value=completed) as run,
            ):
                control.provision_handoff()

        command = run.call_args.args[0]
        offsite_index = command.index("--offsite-remote")
        self.assertEqual("github", command[offsite_index + 1])

    def test_health_uses_the_candidate_startup_response_bound(self) -> None:
        control = _load_control()
        with mock.patch.object(
            control,
            "_request",
            return_value=(200, {}, b'{"status":"ok"}'),
        ) as request:
            self.assertEqual({"status": "ok"}, control.health(28667))
        request.assert_called_once_with(
            "http://127.0.0.1:28667/healthz",
            timeout=control.CANDIDATE_HEALTH_RESPONSE_TIMEOUT_SECONDS,
        )
        self.assertEqual(30, control.CANDIDATE_HEALTH_RESPONSE_TIMEOUT_SECONDS)

    def test_ctm_backend_start_binds_home_to_generation_runtime_root(self) -> None:
        control = _load_control()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "candidate-final-successor"
            workspace = Path(temporary) / "chatgpt-self-iteration-1234567"
            workspace.mkdir()
            runtime_root = workspace.parent / ".ctm-runtime-harness-backend-1234567"
            binding = SimpleNamespace(
                backend_workspace_root=str(workspace.resolve()),
                gateway_source_commit="1234567" + "0" * 33,
            )
            process = mock.Mock()
            process.pid = 12345
            process.poll.return_value = None
            with (
                mock.patch.object(
                    control, "_candidate_binding_for_root", return_value=binding
                ),
                mock.patch.object(control, "_ctm_source_preflight"),
                mock.patch.object(control, "_ctm_runtime_root", return_value=runtime_root),
                mock.patch.object(control, "_ctm_pid", return_value=None),
                mock.patch.object(control, "_port_free"),
                mock.patch.object(control, "_ctm_backend_health"),
                mock.patch.object(control.subprocess, "Popen", return_value=process) as popen,
                mock.patch.dict(
                    os.environ,
                    {"HOME": "/caller/home", "PATH": "/usr/bin"},
                    clear=True,
                ),
            ):
                control._ctm_backend_start(root)
                environment = popen.call_args.kwargs["env"]
                runtime_mode = runtime_root.stat().st_mode & 0o777
        self.assertEqual(str(runtime_root), environment["HOME"])
        self.assertNotEqual("/caller/home", environment["HOME"])
        self.assertEqual(str(runtime_root), environment["CODING_TOOLS_MCP_RUNTIME_ROOT"])
        self.assertEqual(0o700, runtime_mode)

    def test_successor_database_staging_copies_exact_predecessor_sqlite(self) -> None:
        control = _load_control()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "candidate-final-successor"
            predecessor = Path(temporary) / "candidate-final-predecessor"
            source = predecessor / "data" / "gateway.sqlite3"
            source.parent.mkdir(parents=True)
            with sqlite3.connect(source) as connection:
                connection.execute(
                    "CREATE TABLE schema_migrations (version INTEGER NOT NULL)"
                )
                connection.execute("INSERT INTO schema_migrations (version) VALUES (9)")
            predecessor_descriptor = root / "predecessor.json"
            predecessor_descriptor.parent.mkdir(parents=True)
            predecessor_descriptor.write_text("{}\n", encoding="ascii")
            database = root / "data" / "gateway.sqlite3"
            with (
                mock.patch.object(control, "ROOT", root),
                mock.patch.object(control, "DATABASE_PATH", database),
                mock.patch.object(control, "PREDECESSOR_PATH", predecessor_descriptor),
                mock.patch.object(control, "_pid", return_value=None),
                mock.patch.object(control, "_assert_staged_for_handoff"),
                mock.patch.object(
                    control,
                    "_predecessor",
                    return_value=(predecessor, {"candidate_id": predecessor.name}),
                ) as predecessor_lookup,
            ):
                control.stage_database()
            predecessor_lookup.assert_called_once_with()
            with sqlite3.connect(database) as connection:
                self.assertEqual(
                    (9,),
                    connection.execute(
                        "SELECT MAX(version) FROM schema_migrations"
                    ).fetchone(),
                )

    def test_handoff_environment_seals_sqlite_tmpdir_and_rejects_a_conflict(self) -> None:
        control = _load_control()
        import launch_gateway as launcher

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "candidate-final-test"
            runtime_dir = root / "run"
            runtime_dir.mkdir(parents=True)
            source_paths = (root / "source-a", root / "source-b", root / "source-c")
            with (
                mock.patch.object(control, "ROOT", root),
                mock.patch.object(control, "_source_paths", return_value=source_paths),
                mock.patch.object(launcher, "ROOT", root),
                mock.patch.object(
                    launcher,
                    "protected_secret_environment",
                    return_value={"AUTHORITY_HMAC_KEY_B64": "test", "GATEWAY_PRINCIPAL_HMAC_KEY_B64": "test"},
                ),
                mock.patch.dict(os.environ, {"LANG": "C", "TMPDIR": "/caller/tmp"}, clear=True),
            ):
                environment = control._handoff_environment()
                with mock.patch.dict(os.environ, {"SQLITE_TMPDIR": "/caller/sqlite"}):
                    with self.assertRaisesRegex(RuntimeError, "SQLITE_TMPDIR conflicts"):
                        control._handoff_environment()
        self.assertEqual(str(runtime_dir.resolve()), environment["SQLITE_TMPDIR"])
        self.assertNotIn("TMPDIR", environment)

    def test_stop_waits_for_both_private_listener_ports(self) -> None:
        control = _load_control()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                mock.patch.object(control, "PID_FILE", root / "gateway.pid"),
                mock.patch.object(control, "RUN_FILE", root / "gateway.json"),
                mock.patch.object(control, "_pid", return_value=12345),
                mock.patch.object(control, "_pid_exists", return_value=True),
                mock.patch.object(
                    control,
                    "_run_metadata",
                    return_value={
                        "binding_sha256": "0" * 64,
                        "gateway_port": 28667,
                        "introspection_port": 28544,
                    },
                ),
                mock.patch.object(control.os, "kill") as kill,
                mock.patch.object(
                    control,
                    "_candidate_ports_closed",
                    side_effect=(False, True),
                ) as ports_closed,
                mock.patch.object(control.time, "sleep"),
            ):
                control.stop(require_healthy=False)
        kill.assert_called_once_with(12345, control.signal.SIGTERM)
        self.assertEqual(2, ports_closed.call_count)
        self.assertEqual(
            {"gateway_port": 28667, "introspection_port": 28544},
            ports_closed.call_args.kwargs,
        )

    def test_oauth_restart_accepts_the_upstream_authorization_continuation(self) -> None:
        control = _load_control()
        expected_upstream_authorization_prefix = "https://mcp.oceanode.space/oauth/authorize?"
        self.assertEqual(expected_upstream_authorization_prefix, control.UPSTREAM_AUTHORIZATION_PREFIX)
        with (
            mock.patch.object(
                control, "_gateway_port", return_value=control.CANARY_GATEWAY_PORT
            ),
            mock.patch.object(control, "health", return_value={}),
            mock.patch.object(control, "_assert_final_health"),
            mock.patch.object(
                control,
                "_json_request",
                return_value=(201, {}, {"client_id": "fixed-downstream-client"}),
            ),
            mock.patch.object(control, "stop") as stop,
            mock.patch.object(control, "start", return_value={}) as start,
            mock.patch.object(
                control,
                "_authorization_response",
                side_effect=(
                    (302, {"location": expected_upstream_authorization_prefix + "bounded"}, b""),
                    (400, {}, b""),
                ),
            ) as authorization_response,
        ):
            control.oauth_restart()
        stop.assert_called_once_with()
        start.assert_called_once_with(
            gateway_port=control.CANARY_GATEWAY_PORT,
            introspection_port=control.CANARY_INTROSPECTION_PORT,
        )
        self.assertEqual(2, authorization_response.call_count)

    def test_authorization_response_captures_the_first_loopback_hop(self) -> None:
        control = _load_control()
        response = mock.Mock(
            status=302,
            headers={
                "Location": "https://mcp.oceanode.space/oauth/authorize?bounded"
            },
        )
        response.read.return_value = b""
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch.object(
            control.http.client, "HTTPConnection", return_value=connection
        ) as factory:
            status, headers, body = control._authorization_response(
                gateway_port=control.CANARY_GATEWAY_PORT,
                client_id="fixed-downstream-client",
                redirect_uri="http://127.0.0.1:38461/candidate-final-dcr",
            )
        self.assertEqual(302, status)
        self.assertEqual(
            "https://mcp.oceanode.space/oauth/authorize?bounded",
            headers["location"],
        )
        self.assertEqual(b"", body)
        factory.assert_called_once_with(
            "127.0.0.1",
            control.CANARY_GATEWAY_PORT,
            timeout=control.OAUTH_RESTART_RESPONSE_TIMEOUT_SECONDS,
        )
        self.assertEqual("GET", connection.request.call_args.args[0])
        self.assertTrue(
            connection.request.call_args.args[1].startswith("/oauth/authorize?")
        )
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(connection.request.call_args.args[1]).query
        )
        self.assertEqual(
            [
                (
                    "coding.mutate coding.read coding.session harness.read "
                    "harness.task.create harness.write"
                )
            ],
            query["scope"],
        )
        connection.close.assert_called_once_with()

    def test_successor_promotion_stops_verified_predecessor_only_after_canary(self) -> None:
        control = _load_control()
        predecessor = Path("/srv/chatgpt-mcp-workspace/harness-gateway-infra/runtime/e5-test/candidate-final-1111111")
        events: list[str] = []

        def ctm_event(prefix: str, root: Path) -> None:
            generation = "predecessor" if root == predecessor else "successor"
            events.append(f"{generation}-ctm-{prefix}")

        with (
            mock.patch.object(control, "_gateway_port", return_value=control.CANARY_GATEWAY_PORT),
            mock.patch.object(control, "health", return_value={}),
            mock.patch.object(
                control,
                "_assert_final_health",
                side_effect=lambda _report: events.append("canary-health"),
            ),
            mock.patch.object(
                control,
                "_predecessor",
                return_value=(predecessor, {"candidate_id": "candidate-final-1111111"}),
            ),
            mock.patch.object(
                control,
                "_predecessor_control",
                side_effect=lambda _root, command: events.append("predecessor-" + command),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_health",
                side_effect=lambda root: ctm_event("health", root),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_stop",
                side_effect=lambda root, **_kwargs: ctm_event("stop", root),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_start",
                side_effect=lambda root: ctm_event("start", root),
            ),
            mock.patch.object(control, "stop", side_effect=lambda *args, **kwargs: events.append("successor-stop")),
            mock.patch.object(
                control,
                "start",
                side_effect=lambda **_kwargs: events.append("successor-public-start") or {},
            ),
        ):
            control.promote_successor()
        self.assertEqual(
            [
                "canary-health",
                "predecessor-health",
                "predecessor-ctm-health",
                "successor-stop",
                "predecessor-stop",
                "predecessor-ctm-stop",
                "successor-ctm-start",
                "successor-ctm-health",
                "successor-public-start",
                "canary-health",
            ],
            events,
        )

    def test_candidate_b_degraded_owner_stop_is_exact_and_bounded(self) -> None:
        control = _load_control()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "candidate-b"
            run = root / "run"
            logs = root / "logs"
            run.mkdir(parents=True)
            logs.mkdir()
            pid_file = run / "gateway.pid"
            run_file = run / "gateway.json"
            log_file = logs / "gateway.log"
            pid_file.write_text("12345\n", encoding="ascii")
            run_file.write_text(
                '{"gateway_port":28666,"introspection_port":28665}\n',
                encoding="utf-8",
            )
            log_file.write_text(
                "INFO: Started server process [12345]\n"
                "INFO: Uvicorn running on http://127.0.0.1:28666\n",
                encoding="utf-8",
            )
            with (
                mock.patch.object(control, "CANDIDATE_B_PID_FILE", pid_file),
                mock.patch.object(control, "CANDIDATE_B_RUN_FILE", run_file),
                mock.patch.object(control, "CANDIDATE_B_LOG_FILE", log_file),
                mock.patch.object(control, "_pid_exists", return_value=True),
                mock.patch.object(
                    control,
                    "_request",
                    return_value=(503, {}, b'{"error":"temporarily_unavailable"}'),
                ),
                mock.patch.object(control, "_candidate_b_discovery") as discovery,
                mock.patch.object(control, "_candidate_ports_closed", return_value=True),
                mock.patch.object(control.os, "kill") as kill,
            ):
                owner = control._candidate_b_owner()
                self.assertEqual((12345, 28666, 28665), owner)
                control._candidate_b_stop_degraded_owner(owner)
            discovery.assert_called_once_with(28666)
            kill.assert_called_once_with(12345, control.signal.SIGTERM)
            self.assertFalse(pid_file.exists())
            self.assertFalse(run_file.exists())

    def test_candidate_b_degraded_owner_stop_rejects_unknown_health(self) -> None:
        control = _load_control()
        owner = (12345, control.CANDIDATE_B_CANARY_GATEWAY_PORT, control.CANDIDATE_B_CANARY_INTROSPECTION_PORT)
        with (
            mock.patch.object(control, "_pid_exists", return_value=True),
            mock.patch.object(control.os, "kill") as kill,
        ):
            with self.assertRaisesRegex(RuntimeError, "not the exact degraded state"):
                control._candidate_b_stop_degraded_owner(
                    owner,
                    response=(503, {}, b'{"error":"different"}'),
                )
        kill.assert_not_called()

    def test_candidate_b_degraded_owner_stop_requires_discovery_fingerprint(self) -> None:
        control = _load_control()
        owner = (12345, control.CANDIDATE_B_CANARY_GATEWAY_PORT, control.CANDIDATE_B_CANARY_INTROSPECTION_PORT)
        with (
            mock.patch.object(control, "_pid_exists", return_value=True),
            mock.patch.object(
                control,
                "_candidate_b_discovery",
                side_effect=RuntimeError("Candidate-B OAuth discovery fingerprint differs"),
            ),
            mock.patch.object(control.os, "kill") as kill,
        ):
            with self.assertRaisesRegex(RuntimeError, "discovery fingerprint"):
                control._candidate_b_stop_degraded_owner(
                    owner,
                    response=(503, {}, b'{"error":"temporarily_unavailable"}'),
                )
        kill.assert_not_called()

    def test_candidate_b_public_recovery_replaces_exact_degraded_canary(self) -> None:
        control = _load_control()
        owner = (12345, control.CANDIDATE_B_CANARY_GATEWAY_PORT, control.CANDIDATE_B_CANARY_INTROSPECTION_PORT)
        events: list[str] = []
        with (
            mock.patch.object(control, "_candidate_b_owner", return_value=owner),
            mock.patch.object(control, "_pid_exists", return_value=True),
            mock.patch.object(
                control,
                "_request",
                return_value=(503, {}, b'{"error":"temporarily_unavailable"}'),
            ),
            mock.patch.object(
                control,
                "_candidate_b_stop_degraded_owner",
                side_effect=lambda _owner, **_kwargs: events.append("degraded-stop"),
            ),
            mock.patch.object(
                control,
                "_candidate_b_control",
                side_effect=lambda command: events.append(command),
            ),
            mock.patch.object(
                control,
                "_candidate_b_health",
                side_effect=lambda: events.append("public-health") or {},
            ),
        ):
            control._candidate_b_start_public()
        self.assertEqual(["degraded-stop", "start-public", "public-health"], events)

    def test_successor_promotion_failure_restores_exact_predecessor_first(self) -> None:
        control = _load_control()
        predecessor = Path("/srv/chatgpt-mcp-workspace/harness-gateway-infra/runtime/e5-test/candidate-final-1111111")
        events: list[str] = []

        def ctm_event(prefix: str, root: Path) -> None:
            generation = "predecessor" if root == predecessor else "successor"
            events.append(f"{generation}-ctm-{prefix}")

        def start(**_kwargs: object) -> object:
            events.append("successor-public-start")
            raise RuntimeError("synthetic promotion failure")

        with (
            mock.patch.object(control, "_gateway_port", return_value=control.CANARY_GATEWAY_PORT),
            mock.patch.object(control, "health", return_value={}),
            mock.patch.object(control, "_assert_final_health"),
            mock.patch.object(
                control,
                "_predecessor",
                return_value=(predecessor, {"candidate_id": "candidate-final-1111111"}),
            ),
            mock.patch.object(
                control,
                "_predecessor_control",
                side_effect=lambda _root, command: events.append("predecessor-" + command),
            ),
            mock.patch.object(
                control,
                "_predecessor_start_public",
                side_effect=lambda _root: events.append("predecessor-public-start"),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_health",
                side_effect=lambda root: ctm_event("health", root),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_stop",
                side_effect=lambda root, **_kwargs: ctm_event("stop", root),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_start",
                side_effect=lambda root: ctm_event("start", root),
            ),
            mock.patch.object(
                control,
                "stop",
                side_effect=lambda *args, **kwargs: events.append("successor-stop"),
            ),
            mock.patch.object(control, "start", side_effect=start),
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
        ):
            with self.assertRaisesRegex(RuntimeError, "predecessor recovery attempted"):
                control.promote_successor()
        self.assertEqual(
            [
                "predecessor-health",
                "predecessor-ctm-health",
                "successor-stop",
                "predecessor-stop",
                "predecessor-ctm-stop",
                "successor-ctm-start",
                "successor-ctm-health",
                "successor-public-start",
                "successor-stop",
                "successor-ctm-stop",
                "predecessor-ctm-start",
                "predecessor-ctm-health",
                "predecessor-public-start",
                "predecessor-health",
            ],
            events,
        )
        candidate_b.assert_not_called()

    def test_successor_rollback_switches_ctm_before_predecessor_gateway(self) -> None:
        control = _load_control()
        predecessor = Path("/srv/chatgpt-mcp-workspace/harness-gateway-infra/runtime/e5-test/candidate-final-1111111")
        events: list[str] = []

        def ctm_event(prefix: str, root: Path) -> None:
            generation = "predecessor" if root == predecessor else "successor"
            events.append(f"{generation}-ctm-{prefix}")

        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(control, "_gateway_port", return_value=control.PUBLIC_GATEWAY_PORT),
            mock.patch.object(control, "health", return_value={}),
            mock.patch.object(
                control,
                "_assert_final_health",
                side_effect=lambda _report: events.append("successor-health"),
            ),
            mock.patch.object(
                control,
                "_predecessor",
                return_value=(predecessor, {"candidate_id": "candidate-final-1111111"}),
            ),
            mock.patch.object(
                control,
                "_predecessor_start_public",
                side_effect=lambda _root: events.append("predecessor-public-start"),
            ),
            mock.patch.object(
                control,
                "_predecessor_control",
                side_effect=lambda _root, command: events.append("predecessor-" + command),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_health",
                side_effect=lambda root: ctm_event("health", root),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_stop",
                side_effect=lambda root, **_kwargs: ctm_event("stop", root),
            ),
            mock.patch.object(
                control,
                "_ctm_backend_start",
                side_effect=lambda root: ctm_event("start", root),
            ),
            mock.patch.object(
                control,
                "stop",
                side_effect=lambda *args, **kwargs: events.append("successor-stop"),
            ),
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
        ):
            control.rollback_successor()
        self.assertEqual(
            [
                "successor-health",
                "successor-ctm-health",
                "successor-stop",
                "successor-ctm-stop",
                "predecessor-ctm-start",
                "predecessor-ctm-health",
                "predecessor-public-start",
                "predecessor-health",
            ],
            events,
        )
        candidate_b.assert_not_called()


if __name__ == "__main__":
    unittest.main()
