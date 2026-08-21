"""Offline, owner-operated Coding Tools catalog-lock regeneration.

The utility intentionally performs no network operation and accepts no
credential, header, bearer, or session input.  Its capture is the canonical
JSON value below, assembled by an owner-controlled raw MCP observer from one
``initialize`` result and a complete ordered ``tools/list`` traversal::

    {
      "initialize_result": { ... },
      "tools_list_pages": [
        {"request_cursor": null, "result": {"tools": [ ... ]}},
        {"request_cursor": "next", "result": {"tools": [ ... ]}}
      ]
    }

Only the result values belong in the capture.  HTTP headers, bearer material,
cookies, request IDs, and session identifiers are deliberately outside this
format.  The output remains an observed catalog lock for the fixed public
Coding Tools endpoint; an operator must separately compare an isolated
backend capture with the public target before installing that lock.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from .coding_tools_catalog import (
    MAX_CATALOG_BYTES,
    MAX_CATALOG_CURSOR_BYTES,
    MAX_CATALOG_PAGES,
    CatalogFailure,
    CatalogGateError,
    CatalogObservation,
    CatalogPolicy,
    canonicalize_strict_json,
    load_catalog_policy,
    parse_catalog_connection_identity,
    parse_catalog_lock,
    parse_strict_json,
    serialize_observed_catalog_lock,
    CatalogAccumulator,
)


MAX_CATALOG_CAPTURE_BYTES = MAX_CATALOG_BYTES * 2
_CAPTURE_KEYS = frozenset({"initialize_result", "tools_list_pages"})
_PAGE_KEYS = frozenset({"request_cursor", "result"})


def _malformed_capture() -> CatalogGateError:
    return CatalogGateError(CatalogFailure.CATALOG_MALFORMED, "catalog capture is malformed")


def _exact_capture_object(value: object, keys: frozenset[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != keys:
        raise _malformed_capture()
    return value


def observation_from_catalog_capture(
    capture_raw: bytes, *, policy: CatalogPolicy | None = None
) -> CatalogObservation:
    """Build one complete observation from a credential-free raw-result capture."""

    selected_policy = load_catalog_policy() if policy is None else policy
    capture = parse_strict_json(
        capture_raw,
        maximum_bytes=MAX_CATALOG_CAPTURE_BYTES,
        maximum_depth=40,
        maximum_nodes=MAX_CATALOG_BYTES,
        detail="catalog capture",
    )
    capture_object = _exact_capture_object(capture, _CAPTURE_KEYS)
    initialize_result = capture_object["initialize_result"]
    if not isinstance(initialize_result, dict):
        raise _malformed_capture()
    if initialize_result.get("protocolVersion") != selected_policy.protocol_version:
        raise _malformed_capture()
    initialize_json = canonicalize_strict_json(initialize_result)
    server_name, server_version, tools_capability = parse_catalog_connection_identity(
        initialize_json,
        profile_id=selected_policy.profile_id,
    )
    pages = capture_object["tools_list_pages"]
    if not isinstance(pages, list) or not pages or len(pages) > MAX_CATALOG_PAGES:
        raise _malformed_capture()
    accumulator = CatalogAccumulator(
        profile_id=selected_policy.profile_id,
        protocol_version=selected_policy.protocol_version,
        server_name=server_name,
        server_version=server_version,
        tools_capability=tools_capability,
        policy=selected_policy,
    )
    for page_value in pages:
        page = _exact_capture_object(page_value, _PAGE_KEYS)
        cursor = page["request_cursor"]
        if cursor is not None and (
            not isinstance(cursor, str)
            or not cursor
            or "\x00" in cursor
            or len(cursor.encode("utf-8")) > MAX_CATALOG_CURSOR_BYTES
        ):
            raise _malformed_capture()
        result = page["result"]
        if not isinstance(result, dict):
            raise _malformed_capture()
        accumulator.add_page(
            canonicalize_strict_json(result).encode("utf-8"),
            request_cursor=cursor,
        )
    return accumulator.finish()


def regenerate_catalog_lock_from_capture(
    capture_raw: bytes, *, policy: CatalogPolicy | None = None
) -> tuple[CatalogObservation, bytes]:
    """Return the exact observation and canonical observed-lock bytes."""

    observation = observation_from_catalog_capture(capture_raw, policy=policy)
    raw = serialize_observed_catalog_lock(observation)
    lock = parse_catalog_lock(raw)
    if lock.catalog_sha256 != observation.catalog_sha256:
        raise RuntimeError("catalog lock serialization is inconsistent")
    return observation, raw


def _write_new_file(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.catalog-lock.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            raise FileExistsError(path)
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Regenerate an observed Coding Tools catalog lock offline."
    )
    parser.add_argument("--capture", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        capture_raw = args.capture.read_bytes()
        observation, raw = regenerate_catalog_lock_from_capture(capture_raw)
        _write_new_file(args.output, raw)
        lock = parse_catalog_lock(raw)
    except CatalogGateError as exc:
        print(f"catalog_lock_regeneration={exc.code.value}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError):
        print("catalog_lock_regeneration=failed", file=sys.stderr)
        return 2
    print(f"catalog_lock_sha256={lock.catalog_lock_sha256}")
    print(f"catalog_sha256={lock.catalog_sha256}")
    print(f"policy_sha256={lock.policy_sha256}")
    print(f"tool_count={len(observation.tools)}")
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised by deployment use.
    raise SystemExit(main())
