from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path


class OffsiteGitBackupTests(unittest.TestCase):
    def _git(self, cwd: Path, *args: str) -> str:
        completed = subprocess.run(
            ["git", *args],
            cwd=cwd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return completed.stdout.strip()

    def test_backup_pushes_all_heads_and_tags_and_verifies_release_sha(self) -> None:
        from research import offsite_git_backup

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source"
            remote = root / "remote.git"
            source.mkdir()
            self._git(source, "init", "-b", "main")
            self._git(source, "config", "user.name", "Test User")
            self._git(source, "config", "user.email", "test@example.invalid")
            (source / "README.md").write_text("baseline\n", encoding="utf-8")
            self._git(source, "add", "README.md")
            self._git(source, "commit", "-m", "baseline")
            expected_commit = self._git(source, "rev-parse", "HEAD")
            self._git(source, "branch", "task/release")
            self._git(source, "tag", "v-test")
            subprocess.run(["git", "init", "--bare", str(remote)], check=True)

            report = offsite_git_backup.backup_repository(
                repo=source,
                remote=str(remote),
                required_ref="refs/heads/task/release",
                expected_commit=expected_commit,
            )

            self.assertEqual(report.required_ref, "refs/heads/task/release")
            self.assertEqual(report.expected_commit, expected_commit)
            self.assertEqual(report.local_ref_count, report.remote_ref_count)
            self.assertGreaterEqual(report.local_ref_count, 3)
            self.assertEqual(
                self._git(source, "ls-remote", str(remote), "refs/heads/task/release").split()[0],
                expected_commit,
            )


if __name__ == "__main__":
    unittest.main()
