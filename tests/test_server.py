from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness_gateway.ingress import (
    E4_WRAPPER_NAMES,
    GatewayProjectBinding,
    IngressDeploymentConfig,
)
from harness_gateway.ingress.mcp_sdk import (
    BoundedAuthenticatedASGI,
    IngressHTTPConfig,
)
from harness_gateway.server import create_gateway_app


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


class HealthCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def run_health(self, database_path: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "harness_gateway.server",
                "--db",
                str(database_path),
                "health",
            ],
            cwd=SRC,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_health_command_prints_deterministic_json(self) -> None:
        completed = self.run_health(self.root / "runtime" / "health.db")

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("", completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(
            {
                "application_version",
                "database_reachable",
                "database_schema_version",
                "journal_mode",
            },
            set(report),
        )
        self.assertEqual("0.1.0", report["application_version"])
        self.assertTrue(report["database_reachable"])
        self.assertEqual(9, report["database_schema_version"])
        self.assertIn(report["journal_mode"], {"wal", "delete"})
        self.assertEqual(
            json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n",
            completed.stdout,
        )

    def test_health_command_returns_nonzero_and_stable_error_on_failure(self) -> None:
        directory_instead_of_database = self.root / "not-a-database"
        directory_instead_of_database.mkdir()
        completed = self.run_health(directory_instead_of_database)

        self.assertEqual(1, completed.returncode)
        self.assertEqual("", completed.stdout)
        self.assertEqual(
            {
                "database_reachable": False,
                "error": "storage_initialization_failed",
            },
            json.loads(completed.stderr),
        )

    def test_gateway_composition_root_builds_without_opening_an_adapter(self) -> None:
        workspace = self.root / "workspace"
        workspace.mkdir()
        adapter_calls = 0

        def adapter_factory(_task: object) -> object:
            nonlocal adapter_calls
            adapter_calls += 1
            raise AssertionError("adapter must be request scoped")

        app = create_gateway_app(
            database_path=str(self.root / "runtime" / "gateway.db"),
            ingress_config=IngressDeploymentConfig(
                issuer="https://issuer.example",
                introspection_uri="https://issuer.example/introspect",
                audience="https://gateway.example/mcp",
                client_id="chatgpt-client",
                project_id="project-a",
            ),
            http_config=IngressHTTPConfig(
                allowed_origins=("https://chatgpt.com",)
            ),
            introspector=lambda *_args, **_kwargs: {},
            project_binding=GatewayProjectBinding(
                project_id="project-a",
                workspace_root_id="root-a",
                workspace_root=str(workspace),
                execution_target_id="coding-tools-vps",
            ),
            adapter_factory=adapter_factory,
            principal_active_key_id="key-1",
            principal_keys={"key-1": b"1" * 32},
            worker_instance_hmac_sha256="a" * 64,
            trusted_clock=lambda: "2026-08-16T00:00:00.000000Z",
        )

        self.assertIsInstance(app, BoundedAuthenticatedASGI)
        self.assertEqual(0, adapter_calls)

    def test_gateway_composition_root_activates_e4_only_explicitly(self) -> None:
        workspace = self.root / "workspace-e4"
        workspace.mkdir()
        captured: dict[str, object] = {}

        class _Facade:
            def __init__(self, *, service: object, verifier: object) -> None:
                captured["service"] = service
                captured["verifier"] = verifier

            def asgi_app(self, http_config: object) -> object:
                captured["http_config"] = http_config
                return self

        with patch(
            "harness_gateway.ingress.mcp_sdk.GatewayMCPFacade", _Facade
        ):
            app = create_gateway_app(
                database_path=str(self.root / "runtime" / "gateway-e4.db"),
                ingress_config=IngressDeploymentConfig(
                    issuer="https://issuer.example",
                    introspection_uri="https://issuer.example/introspect",
                    audience="https://gateway.example/mcp",
                    client_id="chatgpt-client",
                    project_id="project-a",
                ),
                http_config=IngressHTTPConfig(
                    allowed_origins=("https://chatgpt.com",)
                ),
                introspector=lambda *_args, **_kwargs: {},
                project_binding=GatewayProjectBinding(
                    project_id="project-a",
                    workspace_root_id="root-a",
                    workspace_root=str(workspace),
                    execution_target_id="coding-tools-vps",
                ),
                adapter_factory=lambda _task: object(),
                principal_active_key_id="key-1",
                principal_keys={"key-1": b"1" * 32},
                worker_instance_hmac_sha256="a" * 64,
                trusted_clock=lambda: "2026-08-16T00:00:00.000000Z",
                enable_e4=True,
            )

        self.assertIsInstance(app, _Facade)
        service = captured["service"]
        self.assertEqual(
            E4_WRAPPER_NAMES,
            tuple(item.name for item in service.registry.descriptors),
        )
        self.assertTrue(service._broker_factory._enable_e4_apply_patch)
        self.assertTrue(service._broker_factory._enable_e4_session_tools)


if __name__ == "__main__":
    unittest.main()
