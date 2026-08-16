"""Thin health CLI and E3 Gateway composition root."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, cast

from harness_gateway import __version__
from harness_gateway.core.contracts import HarnessGatewayError, HealthReport
from harness_gateway.storage import SQLiteStorage

if TYPE_CHECKING:
    from harness_gateway.ingress import TokenIntrospector


def create_gateway_app(
    *,
    database_path: str,
    ingress_config: object,
    http_config: object,
    introspector: TokenIntrospector,
    project_binding: object,
    adapter_factory: Callable[[object], object],
    principal_active_key_id: str,
    principal_keys: Mapping[str, bytes],
    worker_instance_hmac_sha256: str,
    trusted_clock: Callable[[], str],
    enable_e4: bool = False,
):
    """Compose one E3 ASGI app from already loaded, reviewed dependencies.

    Secret loading, reverse-proxy configuration, and process management remain
    deployment responsibilities. Imports stay local so the offline health CLI
    does not initialize the MCP SDK or network stack.
    """

    from harness_gateway.core.contracts import TaskRecord, ValidationError
    from harness_gateway.ingress import (
        DefaultGatewayBrokerFactory,
        GatewayProjectBinding,
        GatewayService,
        IngressDeploymentConfig,
        RFC7662TokenVerifier,
    )
    from harness_gateway.ingress.mcp_sdk import (
        GatewayMCPFacade,
        IngressHTTPConfig,
    )

    if not isinstance(ingress_config, IngressDeploymentConfig):
        raise ValidationError("ingress_config", "must be IngressDeploymentConfig")
    if not isinstance(http_config, IngressHTTPConfig):
        raise ValidationError("http_config", "must be IngressHTTPConfig")
    if not isinstance(project_binding, GatewayProjectBinding):
        raise ValidationError("project_binding", "must be GatewayProjectBinding")
    if not callable(getattr(introspector, "introspect", None)) and not callable(
        introspector
    ):
        raise ValidationError("introspector", "must implement TokenIntrospector")
    if type(enable_e4) is not bool:
        raise ValidationError("enable_e4", "must be boolean")

    with SQLiteStorage(database_path) as storage:
        storage.health_report(__version__)

    def repository_factory() -> SQLiteStorage:
        return SQLiteStorage(database_path)

    broker_factory = DefaultGatewayBrokerFactory(
        project=project_binding,
        adapter_factory=cast(
            Callable[[TaskRecord], object], adapter_factory
        ),
        principal_active_key_id=principal_active_key_id,
        principal_keys=principal_keys,
        worker_instance_hmac_sha256=worker_instance_hmac_sha256,
        trusted_clock=trusted_clock,
        enable_e4_apply_patch=enable_e4,
        enable_e4_session_tools=enable_e4,
    )
    service = GatewayService(
        repository_factory=repository_factory,
        project=project_binding,
        broker_factory=broker_factory,
        clock=trusted_clock,
        enable_e4=enable_e4,
    )
    verifier = RFC7662TokenVerifier(
        config=ingress_config,
        introspector=introspector,
    )
    return GatewayMCPFacade(service=service, verifier=verifier).asgi_app(
        http_config
    )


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
