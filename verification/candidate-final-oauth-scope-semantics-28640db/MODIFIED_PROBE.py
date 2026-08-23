"""Verify that the modified artifact equals the tested Candidate-Final source."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = Path(__file__).resolve().parent
SOURCE = ROOT / "research" / "final-bootstrap-candidate-final-glue" / "gateway_runtime.py"
TEST = ROOT / "research" / "final-bootstrap-candidate-final-glue" / "test_oauth_scope_semantics.py"


def main() -> None:
    modified = ARTIFACT / "MODIFIED_FILE"
    if hashlib.sha256(modified.read_bytes()).digest() != hashlib.sha256(SOURCE.read_bytes()).digest():
        raise RuntimeError("modified artifact differs from tested source")
    completed = subprocess.run(
        [sys.executable, str(TEST)],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("modified scope regression differs")
    print("MODIFIED_REAL_SIX_SCOPE=accepted")
    print("MODIFIED_SUBSET_CANONICALIZATION=accepted")
    print("MODIFIED_REFRESH_OMISSION=retains-original")
    print("MODIFIED_REFRESH_EXPANSION=invalid_grant")
    print("MODIFIED_DIAGNOSTIC=removed")


if __name__ == "__main__":
    main()
