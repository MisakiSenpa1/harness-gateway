"""Thin offline health entrypoint; no MCP transport is started in V1."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from harness_gateway import __version__
from harness_gateway.core.contracts import HarnessGatewayError, HealthReport
from harness_gateway.storage import SQLiteStorage


def get_health_report(database_path: str) -> HealthReport:
    """Initialize local storage and return its deterministic health contract."""

    with SQLiteStorage(database_path) as storage:
        return storage.health_report(__version__)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m harness_gateway.server")
    parser.add_argument("--db", required=True, help="path to the SQLite database")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("health", help="initialize storage and print health JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command != "health":
        return 2
    try:
        report = get_health_report(args.db)
    except HarnessGatewayError:
        error = {
            "database_reachable": False,
            "error": "storage_initialization_failed",
        }
        print(
            json.dumps(error, sort_keys=True, separators=(",", ":")),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(report.to_dict(), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
