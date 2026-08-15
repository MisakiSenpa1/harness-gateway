from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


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
        self.assertEqual(7, report["database_schema_version"])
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


if __name__ == "__main__":
    unittest.main()
