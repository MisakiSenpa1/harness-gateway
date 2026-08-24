"""Deterministic repository test entry for ChatGPT/Harness self-iteration.

The runner intentionally uses only the Python standard library.  It fixes the
import boundary so a dependency-complete interpreter executes the candidate
worktree's ``src`` tree while keeping the repository root importable for test
helpers such as the ``tests`` namespace package.
"""

from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
TESTS = ROOT / "tests"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="self_iteration_test_runner.py")
    parser.add_argument("--pattern", default="test_*.py")
    parser.add_argument("--verbosity", type=int, choices=(0, 1, 2), default=1)
    return parser


def main() -> int:
    args = _parser().parse_args()
    src = str(SRC)
    root = str(ROOT)
    sys.path[:] = [src, root, *(item for item in sys.path if item not in {src, root})]
    suite = unittest.defaultTestLoader.discover(str(TESTS), pattern=args.pattern)
    result = unittest.TextTestRunner(verbosity=args.verbosity).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
