"""Push repository heads/tags to an offsite Git remote and verify them.

Authentication is intentionally delegated to Git's normal credential path.
The helper never accepts or stores credentials itself.
"""

from __future__ import annotations

import argparse
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BackupReport:
    required_ref: str
    expected_commit: str
    local_ref_count: int
    remote_ref_count: int


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return completed.stdout.strip()


def _local_refs(repo: Path) -> dict[str, str]:
    output = _git(
        repo,
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/heads",
        "refs/tags",
    )
    refs: dict[str, str] = {}
    for line in output.splitlines():
        object_id, ref = line.split(" ", 1)
        refs[ref] = object_id
    return refs


def _remote_refs(repo: Path, remote: str) -> dict[str, str]:
    output = _git(repo, "ls-remote", remote, "refs/heads/*", "refs/tags/*")
    refs: dict[str, str] = {}
    for line in output.splitlines():
        object_id, ref = line.split("\t", 1)
        if ref.endswith("^{}"):
            continue
        refs[ref] = object_id
    return refs


def backup_repository(
    *, repo: Path, remote: str, required_ref: str, expected_commit: str
) -> BackupReport:
    repo = repo.resolve()
    local_refs = _local_refs(repo)
    actual_commit = local_refs.get(required_ref)
    if actual_commit != expected_commit:
        raise RuntimeError(
            f"required ref mismatch: {required_ref}={actual_commit!r}, "
            f"expected {expected_commit}"
        )

    _git(repo, "push", remote, "--all")
    _git(repo, "push", remote, "--tags")

    remote_refs = _remote_refs(repo, remote)
    missing_or_mismatched = {
        ref: (object_id, remote_refs.get(ref))
        for ref, object_id in local_refs.items()
        if remote_refs.get(ref) != object_id
    }
    if missing_or_mismatched:
        raise RuntimeError(f"offsite verification failed: {missing_or_mismatched}")

    return BackupReport(
        required_ref=required_ref,
        expected_commit=expected_commit,
        local_ref_count=len(local_refs),
        remote_ref_count=len(remote_refs),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="offsite_git_backup.py")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--remote", required=True)
    parser.add_argument("--required-ref", required=True)
    parser.add_argument("--expected-commit", required=True)
    return parser


def main() -> int:
    args = _parser().parse_args()
    report = backup_repository(
        repo=args.repo,
        remote=args.remote,
        required_ref=args.required_ref,
        expected_commit=args.expected_commit,
    )
    print(
        "OFFSITE_GIT_BACKUP_OK "
        f"ref={report.required_ref} commit={report.expected_commit} "
        f"local_refs={report.local_ref_count} remote_refs={report.remote_ref_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
