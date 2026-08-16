from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LOCK_ROOT = ROOT / "requirements" / "e2"
METADATA_ROOT = ROOT / "docs" / "dependencies" / "mcp-2.0.0"
SOURCE_ROOT = ROOT / "src" / "harness_gateway"
ALLOWED_IMPORTERS = {
    SOURCE_ROOT / "ingress" / "mcp_sdk.py",
    SOURCE_ROOT / "ingress" / "introspection.py",
    SOURCE_ROOT / "tools" / "coding_tools_client.py",
}

EXPECTED_LOCKS = {
    "requirements-cp311-manylinux_2_17_x86_64.lock": (
        "cp311-manylinux_2_17_x86_64",
        28,
        "01828e5521613a5e31f8cc9ee902bea8e113349dcb40437051d2283ae2730d96",
    ),
    "requirements-cp311-win_amd64.lock": (
        "cp311-win_amd64",
        30,
        "3f323600d0f295140a9a0b7f4b07861454dfd0bbd7d2bd3c3819f1f58a930627",
    ),
    "requirements-cp314-manylinux_2_17_x86_64.lock": (
        "cp314-manylinux_2_17_x86_64",
        28,
        "3500b3da5b9b2ff0e03b6425afed0629d97a05a5ab4a4fbae1795390d2cae831",
    ),
    "requirements-cp314-win_amd64.lock": (
        "cp314-win_amd64",
        30,
        "92e6d421f40196827c87ba3c3f54643eeb7579ea706562806ee564df7b4e8c5c",
    ),
}
LOCK_LINE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*==[^\s]+ --hash=sha256:[0-9a-f]{64}$"
)
MCP_WHEEL_SHA256 = (
    "1cb4c75d2d2c7b8c1d756355e5d82a39f2822cc7f13e22a2051d7ca3592349d6"
)
FORBIDDEN_IMPORT_ROOTS = {
    "anyio",
    "httpcore",
    "httpcore2",
    "httpx",
    "httpx2",
    "mcp",
    "mcp_types",
    "pydantic",
    "pydantic_core",
    "sse_starlette",
    "starlette",
    "uvicorn",
}


def load_json(name: str) -> dict[str, object]:
    return json.loads((METADATA_ROOT / name).read_text(encoding="utf-8"))


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class MCPDependencyIsolationTests(unittest.TestCase):
    def test_pyproject_has_only_the_exact_direct_pin(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(["mcp==2.0.0"], data["project"]["dependencies"])
        self.assertEqual(
            ["*.json"],
            data["tool"]["setuptools"]["package-data"]["harness_gateway.tools.data"],
        )

    def test_four_target_locks_are_hash_complete_and_exact(self) -> None:
        self.assertEqual(set(EXPECTED_LOCKS), {path.name for path in LOCK_ROOT.glob("*.lock")})
        support = load_json("support.json")
        recorded_locks = support["locks"]
        self.assertIsInstance(recorded_locks, dict)

        for name, (target, package_count, expected_sha) in EXPECTED_LOCKS.items():
            path = LOCK_ROOT / name
            self.assertEqual(expected_sha, file_sha256(path), name)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertIn(f"# target: {target}", lines)
            package_lines = [line for line in lines if line and not line.startswith("#")]
            self.assertEqual(package_count, len(package_lines), name)
            self.assertTrue(all(LOCK_LINE.fullmatch(line) for line in package_lines), name)
            self.assertEqual(
                1,
                sum(
                    line
                    == f"mcp==2.0.0 --hash=sha256:{MCP_WHEEL_SHA256}"
                    for line in package_lines
                ),
                name,
            )
            record = recorded_locks[name]
            self.assertEqual(expected_sha, record["sha256"])
            self.assertEqual(package_count, record["package_count"])

    def test_key_artifact_and_license_hashes_are_recorded(self) -> None:
        support = load_json("support.json")
        self.assertEqual("mcp==2.0.0", support["direct_dependency"])
        self.assertEqual(MCP_WHEEL_SHA256, support["artifacts"]["mcp_wheel"]["sha256"])
        self.assertFalse(support["artifacts"]["mcp_wheel"]["committed"])
        self.assertEqual(
            "6189335ebbf185eec7e502996e8caec1226c9c86c021e90d5ff56b851a78daa8",
            support["artifacts"]["dependency_bundle"]["sha256"],
        )
        self.assertFalse(support["artifacts"]["dependency_bundle"]["committed"])

        license_metadata = load_json("license.json")
        license_path = METADATA_ROOT / license_metadata["license_file"]["path"]
        self.assertEqual("MIT", license_metadata["license_metadata"])
        self.assertEqual(
            license_metadata["license_file"]["sha256"],
            file_sha256(license_path),
        )

    def test_windows_offline_install_and_linux_limitation_are_explicit(self) -> None:
        offline = load_json("offline-install.json")
        self.assertTrue(offline["all_targets_offline_install_verified"])
        self.assertTrue(offline["native_windows_imports_verified"])
        self.assertFalse(offline["native_linux_imports_verified"])
        self.assertIn("native Linux imports remain", offline["linux_limitation"])

        for target in ("cp311-win_amd64", "cp314-win_amd64"):
            result = offline["targets"][target]
            self.assertTrue(result["ok"])
            self.assertTrue(result["native_import_executed"])
            self.assertEqual("No broken requirements found.", result["pip_check"])
            self.assertEqual("2.0.0", result["sdk_versions"]["mcp"])
            self.assertEqual("2.0.0", result["sdk_versions"]["mcp-types"])

        for target in (
            "cp311-manylinux_2_17_x86_64",
            "cp314-manylinux_2_17_x86_64",
        ):
            result = offline["targets"][target]
            self.assertTrue(result["ok"])
            self.assertFalse(result["native_import_executed"])
            self.assertIn("cross-target", result["verification_mode"])

    def test_vulnerability_review_keeps_its_point_in_time_limitation(self) -> None:
        review = load_json("vulnerability.json")
        self.assertEqual(0, review["reported_vulnerability_count"])
        self.assertIn("point-in-time", review["limitation"])
        self.assertEqual(
            "3cf2334b8312096f77a18f5875b4e16ce23d31dd69583b650cb4ac01356f497a",
            review["source_review_sha256"],
        )

    def test_external_dependency_imports_are_isolated_to_the_client_module(self) -> None:
        violations: list[str] = []
        for path in SOURCE_ROOT.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                roots: list[str] = []
                if isinstance(node, ast.Import):
                    roots = [alias.name.split(".", 1)[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots = [node.module.split(".", 1)[0]]
                for root in roots:
                    if root in FORBIDDEN_IMPORT_ROOTS and path not in ALLOWED_IMPORTERS:
                        violations.append(f"{path.relative_to(ROOT)}:{node.lineno}:{root}")
        self.assertEqual([], violations)


if __name__ == "__main__":
    unittest.main()
