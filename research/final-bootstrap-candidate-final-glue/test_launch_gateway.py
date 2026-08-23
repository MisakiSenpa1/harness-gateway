from __future__ import annotations

import importlib.util
import os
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
            for name in ("ca.pem", "client.pem", "client.key", "server.pem", "server.key"):
                certificate = e5_root / "data" / "mtls" / name
                certificate.parent.mkdir(parents=True, exist_ok=True)
                certificate.touch()
            bundle = SimpleNamespace(
                expires_at_epoch=2_000_000_000,
                generation="mtls-20260823t120000z-deadbeef",
                certificate_environment=lambda: {
                    "INTROSPECTION_CA_CERT": str(e5_root / "data" / "mtls" / "ca.pem"),
                    "INTROSPECTION_CLIENT_CERT": str(e5_root / "data" / "mtls" / "client.pem"),
                    "INTROSPECTION_CLIENT_KEY": str(e5_root / "data" / "mtls" / "client.key"),
                    "INTROSPECTION_SERVER_CERT": str(e5_root / "data" / "mtls" / "server.pem"),
                    "INTROSPECTION_SERVER_KEY": str(e5_root / "data" / "mtls" / "server.key"),
                },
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
        self.assertEqual("2000000000", environment["INTROSPECTION_MTLS_NOT_AFTER_EPOCH"])
        self.assertEqual(
            "mtls-20260823t120000z-deadbeef",
            environment["INTROSPECTION_MTLS_GENERATION"],
        )


class CandidateControlTests(unittest.TestCase):
    def test_final_health_requires_valid_nonsecret_mtls_projection(self) -> None:
        control = _load_control()
        report = {
            "authority_ready": True,
            "catalog_lock_sha256": control.EXPECTED_CATALOG_LOCK_SHA256,
            "database_reachable": True,
            "database_schema_version": 9,
            "enable_e4": True,
            "introspection_mtls_state": "valid",
            "introspection_mtls_expires_in_seconds": 3600,
            "journal_mode": "wal",
            "status": "ok",
            "task_id": "11111111-1111-4111-8111-111111111111",
        }
        binding = SimpleNamespace(task_id=report["task_id"])
        with mock.patch.object(control, "_binding", return_value=binding):
            control._assert_final_health(report)
            for state in ("expired", "expiring_soon", "invalid", None):
                with self.subTest(state=state):
                    rejected = dict(report)
                    rejected["introspection_mtls_state"] = state
                    with self.assertRaisesRegex(RuntimeError, "health"):
                        control._assert_final_health(rejected)

    def test_rotate_mtls_stops_then_starts_the_same_public_ports(self) -> None:
        control = _load_control()
        previous = SimpleNamespace(generation="mtls-20260823t120000z-deadbeef")
        report = {"introspection_mtls_state": "valid"}
        events: list[str] = []

        def record_rotation(root: Path) -> None:
            self.assertEqual(control._mtls_root(), root)
            events.append("rotate")

        def record_stop(*, require_healthy: bool) -> None:
            self.assertFalse(require_healthy)
            events.append("stop")

        def record_start(*, gateway_port: int, introspection_port: int) -> dict[str, object]:
            self.assertEqual(control.PUBLIC_GATEWAY_PORT, gateway_port)
            self.assertEqual(control.PUBLIC_INTROSPECTION_PORT, introspection_port)
            events.append("start")
            return report

        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(
                control,
                "_run_metadata",
                return_value={
                    "binding_sha256": "0" * 64,
                    "gateway_port": control.PUBLIC_GATEWAY_PORT,
                    "introspection_port": control.PUBLIC_INTROSPECTION_PORT,
                },
            ),
            mock.patch.object(control, "active_bundle", return_value=previous),
            mock.patch.object(control, "rotate_bundle", side_effect=record_rotation) as rotate,
            mock.patch.object(control, "stop", side_effect=record_stop) as stop,
            mock.patch.object(control, "start", side_effect=record_start) as start,
            mock.patch.object(control, "_assert_final_health", side_effect=lambda value: events.append("health")) as assert_health,
        ):
            control.rotate_mtls()
        stop.assert_called_once_with(require_healthy=False)
        rotate.assert_called_once_with(control._mtls_root())
        start.assert_called_once_with(
            gateway_port=control.PUBLIC_GATEWAY_PORT,
            introspection_port=control.PUBLIC_INTROSPECTION_PORT,
        )
        assert_health.assert_called_once_with(report)
        self.assertEqual(["rotate", "stop", "start", "health"], events)

    def test_stopped_rotation_publishes_a_generation_without_restarting_any_route(self) -> None:
        control = _load_control()
        with (
            mock.patch.object(control, "_pid", return_value=None),
            mock.patch.object(control, "_run_metadata") as metadata,
            mock.patch.object(control, "active_bundle") as active,
            mock.patch.object(control, "rotate_bundle") as rotate,
            mock.patch.object(control, "stop") as stop,
            mock.patch.object(control, "start") as start,
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
            mock.patch.object(control, "_candidate_b_health") as candidate_b_health,
        ):
            control.rotate_mtls()
        rotate.assert_called_once_with(control._mtls_root())
        metadata.assert_not_called()
        active.assert_not_called()
        stop.assert_not_called()
        start.assert_not_called()
        candidate_b.assert_not_called()
        candidate_b_health.assert_not_called()

    def test_first_rotation_failure_before_stop_keeps_the_existing_route_running(self) -> None:
        control = _load_control()
        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(
                control,
                "_run_metadata",
                return_value={
                    "binding_sha256": "0" * 64,
                    "gateway_port": control.PUBLIC_GATEWAY_PORT,
                    "introspection_port": control.PUBLIC_INTROSPECTION_PORT,
                },
            ),
            mock.patch.object(
                control,
                "active_bundle",
                side_effect=control.MTLSLifecycleError("no prior generation"),
            ),
            mock.patch.object(
                control,
                "rotate_bundle",
                side_effect=control.MTLSLifecycleError("staging failed"),
            ),
            mock.patch.object(control, "stop") as stop,
            mock.patch.object(control, "restore_generation") as restore,
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
        ):
            with self.assertRaisesRegex(RuntimeError, "rotation failed"):
                control.rotate_mtls()
        stop.assert_not_called()
        restore.assert_not_called()
        candidate_b.assert_not_called()

    def test_first_rotation_restart_failure_uses_existing_candidate_b_rollback_route(self) -> None:
        control = _load_control()
        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(
                control,
                "_run_metadata",
                return_value={
                    "binding_sha256": "0" * 64,
                    "gateway_port": control.PUBLIC_GATEWAY_PORT,
                    "introspection_port": control.PUBLIC_INTROSPECTION_PORT,
                },
            ),
            mock.patch.object(
                control,
                "active_bundle",
                side_effect=control.MTLSLifecycleError("no prior generation"),
            ),
            mock.patch.object(control, "rotate_bundle"),
            mock.patch.object(control, "stop") as stop,
            mock.patch.object(control, "start", side_effect=RuntimeError("start failed")),
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
            mock.patch.object(control, "_candidate_b_health") as candidate_b_health,
        ):
            with self.assertRaisesRegex(RuntimeError, "rotation failed"):
                control.rotate_mtls()
        stop.assert_called_once_with(require_healthy=False)
        candidate_b.assert_called_once_with("start-public")
        candidate_b_health.assert_called_once_with()

    def test_prior_generation_restore_failure_uses_public_candidate_b_rollback_route(self) -> None:
        control = _load_control()
        previous = SimpleNamespace(generation="mtls-20260823t120000z-deadbeef")
        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(
                control,
                "_run_metadata",
                return_value={
                    "binding_sha256": "0" * 64,
                    "gateway_port": control.PUBLIC_GATEWAY_PORT,
                    "introspection_port": control.PUBLIC_INTROSPECTION_PORT,
                },
            ),
            mock.patch.object(control, "active_bundle", return_value=previous),
            mock.patch.object(control, "rotate_bundle"),
            mock.patch.object(control, "stop") as stop,
            mock.patch.object(control, "start", side_effect=RuntimeError("replacement start failed")) as start,
            mock.patch.object(
                control, "restore_generation", side_effect=RuntimeError("restore failed")
            ) as restore,
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
            mock.patch.object(control, "_candidate_b_health") as candidate_b_health,
        ):
            with self.assertRaisesRegex(RuntimeError, "rotation failed"):
                control.rotate_mtls()
        stop.assert_called_once_with(require_healthy=False)
        start.assert_called_once_with(
            gateway_port=control.PUBLIC_GATEWAY_PORT,
            introspection_port=control.PUBLIC_INTROSPECTION_PORT,
        )
        restore.assert_called_once_with(control._mtls_root(), previous.generation)
        candidate_b.assert_called_once_with("start-public")
        candidate_b_health.assert_called_once_with()

    def test_prior_generation_restart_failure_uses_public_candidate_b_rollback_route(self) -> None:
        control = _load_control()
        previous = SimpleNamespace(generation="mtls-20260823t120000z-deadbeef")
        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(
                control,
                "_run_metadata",
                return_value={
                    "binding_sha256": "0" * 64,
                    "gateway_port": control.PUBLIC_GATEWAY_PORT,
                    "introspection_port": control.PUBLIC_INTROSPECTION_PORT,
                },
            ),
            mock.patch.object(control, "active_bundle", return_value=previous),
            mock.patch.object(control, "rotate_bundle"),
            mock.patch.object(control, "stop") as stop,
            mock.patch.object(control, "start", side_effect=RuntimeError("start failed")) as start,
            mock.patch.object(control, "restore_generation") as restore,
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
            mock.patch.object(control, "_candidate_b_health") as candidate_b_health,
        ):
            with self.assertRaisesRegex(RuntimeError, "rotation failed"):
                control.rotate_mtls()
        stop.assert_called_once_with(require_healthy=False)
        self.assertEqual(2, start.call_count)
        restore.assert_called_once_with(control._mtls_root(), previous.generation)
        candidate_b.assert_called_once_with("start-public")
        candidate_b_health.assert_called_once_with()

    def test_canary_rotation_restore_failure_does_not_change_candidate_b_route(self) -> None:
        control = _load_control()
        previous = SimpleNamespace(generation="mtls-20260823t120000z-deadbeef")
        with (
            mock.patch.object(control, "_pid", return_value=12345),
            mock.patch.object(
                control,
                "_run_metadata",
                return_value={
                    "binding_sha256": "0" * 64,
                    "gateway_port": control.CANARY_GATEWAY_PORT,
                    "introspection_port": control.CANARY_INTROSPECTION_PORT,
                },
            ),
            mock.patch.object(control, "active_bundle", return_value=previous),
            mock.patch.object(control, "rotate_bundle"),
            mock.patch.object(control, "stop"),
            mock.patch.object(control, "start", side_effect=RuntimeError("start failed")),
            mock.patch.object(control, "restore_generation", side_effect=RuntimeError("restore failed")),
            mock.patch.object(control, "_candidate_b_control") as candidate_b,
            mock.patch.object(control, "_candidate_b_health") as candidate_b_health,
        ):
            with self.assertRaisesRegex(RuntimeError, "rotation failed"):
                control.rotate_mtls()
        candidate_b.assert_not_called()
        candidate_b_health.assert_not_called()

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


if __name__ == "__main__":
    unittest.main()
