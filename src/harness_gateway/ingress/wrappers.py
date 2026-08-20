"""Closed E3/E4 wrapper registry with locally owned schemas and validation."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import cast

from harness_gateway.core.contracts import (
    MAX_CODE_FILE_BYTES,
    MAX_CODE_PATH_BYTES,
    MAX_MEMORY_QUERY_BYTES,
    MAX_PAGE_SIZE,
    MAX_TOOL_ARGUMENT_BYTES,
    MAX_TOOL_CONTENT_ITEM_BYTES,
    MAX_TOOL_RESULT_BYTES,
    ValidationError,
)
from harness_gateway.core.tasks import MAX_OBJECTIVE_BYTES, MAX_TITLE_BYTES

from .contracts import (
    IngressError,
    IngressFailureCode,
    canonical_scope_tuple,
    canonical_uuid,
)


MAX_WRAPPER_PATH_BYTES = MAX_CODE_PATH_BYTES
MAX_WRAPPER_GLOB_BYTES = MAX_CODE_PATH_BYTES
MAX_WRAPPER_QUERY_BYTES = MAX_MEMORY_QUERY_BYTES
MAX_WRAPPER_LIST_RESULTS = MAX_PAGE_SIZE
MAX_WRAPPER_SEARCH_RESULTS = 100
MAX_WRAPPER_LINE_NUMBER = 2_147_483_647
MAX_EVENT_LIST_LIMIT = 100
MAX_GIT_LOG_LIMIT = 100
MAX_APPLY_PATCH_BYTES = MAX_TOOL_ARGUMENT_BYTES - 512
MAX_EXEC_COMMAND_BYTES = 65_536
MAX_EXEC_TIMEOUT_MS = 600_000

E3_WRAPPER_NAMES = (
    "harness_health",
    "harness_task_get",
    "harness_event_list",
    "coding_server_info",
    "coding_check_exec_environment",
    "coding_read_file",
    "coding_list_dir",
    "coding_list_files",
    "coding_search_text",
    "coding_git_status",
    "coding_git_diff",
    "coding_git_log",
    "coding_git_show",
    "coding_git_blame",
    "coding_view_image",
)

E4_WRAPPER_NAMES = (
    "harness_health",
    "harness_task_get",
    "harness_event_list",
    "harness_task_create",
    "harness_task_transition",
    *E3_WRAPPER_NAMES[3:],
    "coding_apply_patch",
    "coding_exec_command",
    "coding_read_output",
    "coding_kill_session",
)

_SHA256 = re.compile(r"[0-9a-f]{64}")
_GIT_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_WINDOWS_DRIVE = re.compile(r"[A-Za-z]:")
_WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", re.I)


def _bounded_string(value: object, name: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValidationError(name, "must be nonempty NUL-free text")
    if unicodedata.normalize("NFC", value) != value:
        raise ValidationError(name, "must use NFC-normalized text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(name, "must use valid UTF-8 text") from exc
    if len(encoded) > maximum:
        raise ValidationError(name, f"must be at most {maximum} bytes")
    return value


def _bounded_int(value: object, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(name, "must be an integer")
    if value < minimum or value > maximum:
        raise ValidationError(name, "is outside the closed numeric bound")
    return value


def canonical_task_relative_path(
    value: object,
    field_name: str = "path",
    *,
    allow_workspace_root: bool = False,
) -> str:
    text = _bounded_string(value, field_name, MAX_WRAPPER_PATH_BYTES)
    if text == ".":
        if allow_workspace_root:
            return text
        raise ValidationError(field_name, "must identify a task-relative child path")
    if (
        text.startswith(("/", "\\"))
        or "\\" in text
        or ":" in text
        or "//" in text
        or _WINDOWS_DRIVE.match(text)
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in text)
    ):
        raise ValidationError(field_name, "must be a canonical task-relative POSIX path")
    parts = text.split("/")
    if any(
        part in {"", ".", ".."}
        or part.endswith((".", " "))
        or _WINDOWS_DEVICE.fullmatch(part) is not None
        for part in parts
    ):
        raise ValidationError(field_name, "contains a forbidden path component")
    path = PurePosixPath(text)
    if path.is_absolute() or path.as_posix() != text:
        raise ValidationError(field_name, "must use canonical POSIX spelling")
    return text


def _canonical_glob(value: object, field_name: str) -> str:
    text = _bounded_string(value, field_name, MAX_WRAPPER_GLOB_BYTES)
    if (
        text.startswith(("/", "\\"))
        or "\\" in text
        or ":" in text
        or "//" in text
        or _WINDOWS_DRIVE.match(text)
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in text)
    ):
        raise ValidationError(field_name, "must be a task-relative POSIX glob")
    if any(part in {"", ".", ".."} for part in text.split("/")):
        raise ValidationError(field_name, "contains a forbidden glob component")
    return text


def validate_git_revision(value: object, field_name: str = "revision") -> str:
    if value == "HEAD":
        return "HEAD"
    if not isinstance(value, str) or _GIT_OBJECT_ID.fullmatch(value) is None:
        raise ValidationError(
            field_name, "must be HEAD or one full lowercase Git object ID"
        )
    return value


def _sha256(value: object, field_name: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValidationError(field_name, "must be a lowercase SHA-256 digest")
    return value


def _enum(*allowed: str) -> Callable[[object, str], str]:
    choices = frozenset(allowed)

    def validate(value: object, field_name: str) -> str:
        if not isinstance(value, str) or value not in choices:
            raise ValidationError(field_name, "must use a closed value")
        return value

    return validate


@dataclass(frozen=True, slots=True)
class _FieldSpec:
    name: str
    schema_json: str
    validator: Callable[[object, str], object] = field(repr=False, compare=False)
    required: bool = True
    upstream_name: str | None = None

    @property
    def schema(self) -> dict[str, object]:
        return cast(dict[str, object], json.loads(self.schema_json))


def _field(
    name: str,
    schema: Mapping[str, object],
    validator: Callable[[object, str], object],
    *,
    required: bool = True,
    upstream_name: str | None = None,
) -> _FieldSpec:
    return _FieldSpec(
        name,
        json.dumps(schema, sort_keys=True, separators=(",", ":")),
        validator,
        required,
        upstream_name,
    )


def _uuid_field(
    name: str,
    *,
    required: bool = True,
    upstream_name: str | None = None,
) -> _FieldSpec:
    return _field(
        name,
        {"format": "uuid", "type": "string"},
        canonical_uuid,
        required=required,
        upstream_name=upstream_name,
    )


def _integer_field(
    name: str,
    minimum: int,
    maximum: int,
    *,
    required: bool = True,
    upstream_name: str | None = None,
) -> _FieldSpec:
    return _field(
        name,
        {"maximum": maximum, "minimum": minimum, "type": "integer"},
        lambda value, field_name: _bounded_int(value, field_name, minimum, maximum),
        required=required,
        upstream_name=upstream_name,
    )


def _path_field(
    name: str,
    *,
    required: bool = True,
    allow_root: bool = False,
    upstream_name: str | None = None,
) -> _FieldSpec:
    return _field(
        name,
        {"maxLength": MAX_WRAPPER_PATH_BYTES, "minLength": 1, "type": "string"},
        lambda value, field_name: canonical_task_relative_path(
            value, field_name, allow_workspace_root=allow_root
        ),
        required=required,
        upstream_name=upstream_name,
    )


def _text_field(
    name: str,
    maximum: int,
    *,
    required: bool = True,
    upstream_name: str | None = None,
    validator: Callable[[object, str], object] | None = None,
) -> _FieldSpec:
    return _field(
        name,
        {"maxLength": maximum, "minLength": 1, "type": "string"},
        validator or (lambda value, field_name: _bounded_string(value, field_name, maximum)),
        required=required,
        upstream_name=upstream_name,
    )


_CODING_COMMON_FIELDS = (
    _uuid_field("invocation_id"),
    _uuid_field("operation_task_id"),
    _integer_field(
        "expected_operation_task_version",
        0,
        9_223_372_036_854_775_807,
        required=False,
    ),
    _field(
        "expected_tool_binding_sha256",
        {"pattern": "^[0-9a-f]{64}$", "type": "string"},
        _sha256,
        required=False,
    ),
    _uuid_field("retry_of_invocation_id", required=False),
)


@dataclass(frozen=True, slots=True)
class ValidatedWrapperCall:
    wrapper_name: str
    operation_task_id: str | None
    invocation_id: str | None
    expected_operation_task_version: int | None
    expected_tool_binding_sha256: str | None
    retry_of_invocation_id: str | None
    local_write_invocation_id: str | None
    arguments_json: str = field(repr=False)
    local_arguments: Mapping[str, object] = field(repr=False)
    upstream_arguments: Mapping[str, object] = field(repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "local_arguments", MappingProxyType(dict(self.local_arguments)))
        object.__setattr__(
            self,
            "upstream_arguments",
            MappingProxyType(dict(self.upstream_arguments)),
        )

    @property
    def task_id(self) -> str | None:
        """Compatibility alias while the E3 composition root adopts the waist name."""

        return self.operation_task_id


@dataclass(frozen=True, slots=True)
class GatewayToolDescriptor:
    name: str
    title: str
    description: str
    required_scopes: tuple[str, ...]
    task_bound: bool
    upstream_tool_name: str | None
    _field_specs: tuple[_FieldSpec, ...] = field(repr=False, compare=False)
    input_schema_json: str = field(repr=False)
    output_schema_json: str = field(repr=False)
    security_schemes_json: str = field(repr=False)
    annotations_json: str = field(repr=False)

    @property
    def input_schema(self) -> dict[str, object]:
        return cast(dict[str, object], json.loads(self.input_schema_json))

    @property
    def output_schema(self) -> dict[str, object]:
        return cast(dict[str, object], json.loads(self.output_schema_json))

    @property
    def security_schemes(self) -> list[dict[str, object]]:
        return cast(list[dict[str, object]], json.loads(self.security_schemes_json))

    @property
    def annotations(self) -> dict[str, bool]:
        return cast(dict[str, bool], json.loads(self.annotations_json))

    def mcp_descriptor(self) -> dict[str, object]:
        security = self.security_schemes
        return {
            "_meta": {"securitySchemes": json.loads(self.security_schemes_json)},
            "annotations": self.annotations,
            "description": self.description,
            "inputSchema": self.input_schema,
            "name": self.name,
            "outputSchema": self.output_schema,
            "securitySchemes": security,
            "title": self.title,
        }

    def validate_arguments(self, arguments: object) -> ValidatedWrapperCall:
        if not isinstance(arguments, Mapping) or any(
            not isinstance(key, str) for key in arguments
        ):
            raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
        specs = {spec.name: spec for spec in self._field_specs}
        if not set(arguments).issubset(specs) or any(
            spec.required and spec.name not in arguments for spec in self._field_specs
        ):
            raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
        try:
            normalized = {
                name: specs[name].validator(arguments[name], name)
                for name in sorted(arguments)
            }
            if "start_line" in normalized and "end_line" in normalized:
                if cast(int, normalized["end_line"]) < cast(int, normalized["start_line"]):
                    raise ValidationError("end_line", "must not precede start_line")
            if (
                normalized.get("retry_of_invocation_id") is not None
                and normalized.get("retry_of_invocation_id")
                == normalized.get("invocation_id")
            ):
                raise ValidationError(
                    "retry_of_invocation_id", "must differ from invocation_id"
                )
            if (
                self.name in {
                    "coding_apply_patch",
                    "coding_exec_command",
                    "coding_read_output",
                    "coding_kill_session",
                }
                and normalized.get("retry_of_invocation_id") is not None
            ):
                raise ValidationError(
                    "retry_of_invocation_id", "mutating replay is disabled"
                )
            if self.name == "harness_task_create" and (
                (normalized.get("parent_task_id") is None)
                != (normalized.get("parent_expected_version") is None)
            ):
                raise ValidationError(
                    "parent_task_id",
                    "parent task ID and expected version must be supplied together",
                )
            common_names = {spec.name for spec in _CODING_COMMON_FIELDS}
            local_arguments = {
                name: normalized[name]
                for name in sorted(normalized)
                if self.upstream_tool_name is None or name not in common_names
            }
            canonical = json.dumps(
                local_arguments,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            if len(canonical.encode("utf-8")) > MAX_TOOL_ARGUMENT_BYTES:
                raise ValidationError("arguments", "exceed the Tool argument bound")
        except (TypeError, ValueError, UnicodeEncodeError, ValidationError):
            raise IngressError(IngressFailureCode.INVALID_ARGUMENTS) from None
        upstream = {
            spec.upstream_name: normalized[spec.name]
            for spec in self._field_specs
            if spec.upstream_name is not None and spec.name in normalized
        }
        return ValidatedWrapperCall(
            wrapper_name=self.name,
            operation_task_id=cast(
                str | None,
                normalized.get("operation_task_id", normalized.get("task_id")),
            ),
            invocation_id=cast(str | None, normalized.get("invocation_id")),
            expected_operation_task_version=cast(
                int | None, normalized.get("expected_operation_task_version")
            ),
            expected_tool_binding_sha256=cast(
                str | None, normalized.get("expected_tool_binding_sha256")
            ),
            retry_of_invocation_id=cast(
                str | None, normalized.get("retry_of_invocation_id")
            ),
            local_write_invocation_id=cast(
                str | None, normalized.get("local_write_invocation_id")
            ),
            arguments_json=canonical,
            local_arguments=local_arguments,
            upstream_arguments=upstream,
        )


def _descriptor(
    name: str,
    title: str,
    description: str,
    scopes: str | tuple[str, ...],
    fields: tuple[_FieldSpec, ...],
    *,
    task_bound: bool,
    upstream_tool_name: str | None = None,
    coding: bool = False,
    read_only: bool = True,
    destructive: bool = False,
    data_schema: Mapping[str, object] | None = None,
) -> GatewayToolDescriptor:
    all_fields = _CODING_COMMON_FIELDS + fields if coding else fields
    properties = {spec.name: spec.schema for spec in all_fields}
    required = [spec.name for spec in all_fields if spec.required]
    input_schema = {
        "additionalProperties": False,
        "properties": properties,
        "required": required,
        "type": "object",
    }
    resolved_data_schema = data_schema
    if resolved_data_schema is None:
        resolved_data_schema = (
            {
                "type": [
                    "array",
                    "boolean",
                    "integer",
                    "null",
                    "number",
                    "object",
                    "string",
                ]
            }
            if coding and read_only
            else {"type": "null"}
        )
    output_schema = {
        "additionalProperties": False,
        "properties": {
            "data": dict(resolved_data_schema),
            "result_schema_version": {"const": 1, "type": "integer"},
        },
        "required": ["data", "result_schema_version"],
        "type": "object",
    }
    required_scopes = (scopes,) if isinstance(scopes, str) else tuple(scopes)
    canonical_scope_tuple(required_scopes)
    security = [{"scopes": list(required_scopes), "type": "oauth2"}]
    annotations = {
        "destructiveHint": destructive,
        "openWorldHint": False,
        "readOnlyHint": read_only,
    }
    return GatewayToolDescriptor(
        name=name,
        title=title,
        description=description,
        required_scopes=required_scopes,
        task_bound=task_bound,
        upstream_tool_name=upstream_tool_name,
        _field_specs=all_fields,
        input_schema_json=json.dumps(input_schema, sort_keys=True, separators=(",", ":")),
        output_schema_json=json.dumps(output_schema, sort_keys=True, separators=(",", ":")),
        security_schemes_json=json.dumps(security, sort_keys=True, separators=(",", ":")),
        annotations_json=json.dumps(annotations, sort_keys=True, separators=(",", ":")),
    )


def _build_descriptors(*, enable_e4: bool = False) -> tuple[GatewayToolDescriptor, ...]:
    revision = lambda required=True, upstream_name="rev": _text_field(
        "revision",
        64,
        required=required,
        upstream_name=upstream_name,
        validator=validate_git_revision,
    )
    e3_descriptors = (
        _descriptor(
            "harness_health",
            "Harness health",
            "Return the bounded Gateway storage health projection.",
            "harness.read",
            (),
            task_bound=False,
            data_schema={
                "additionalProperties": False,
                "properties": {
                    "application_version": {"type": "string"},
                    "database_reachable": {"type": "boolean"},
                    "database_schema_version": {"minimum": 1, "type": "integer"},
                    "journal_mode": {"enum": ["delete", "wal"], "type": "string"},
                },
                "required": [
                    "application_version",
                    "database_reachable",
                    "database_schema_version",
                    "journal_mode",
                ],
                "type": "object",
            },
        ),
        _descriptor(
            "harness_task_get",
            "Get Harness task",
            "Read one exact task record.",
            "harness.read",
            (_uuid_field("task_id"),),
            task_bound=True,
            data_schema={
                "additionalProperties": False,
                "properties": {
                    "created_at": {"type": "string"},
                    "objective": {"type": "string"},
                    "parent_task_id": {"type": ["null", "string"]},
                    "status": {"type": "string"},
                    "task_id": {"type": "string"},
                    "title": {"type": "string"},
                    "updated_at": {"type": "string"},
                    "version": {"minimum": 0, "type": "integer"},
                    "workspace_root_id": {"type": "string"},
                },
                "required": [
                    "created_at", "objective", "parent_task_id", "status",
                    "task_id", "title", "updated_at", "version",
                    "workspace_root_id",
                ],
                "type": "object",
            },
        ),
        _descriptor(
            "harness_event_list",
            "List Harness events",
            "Read one bounded task event page in sequence order.",
            "harness.read",
            (
                _uuid_field("task_id"),
                _integer_field("after_sequence", 0, 9_223_372_036_854_775_807),
                _integer_field("limit", 1, MAX_EVENT_LIST_LIMIT),
            ),
            task_bound=True,
            data_schema={
                "items": {
                    "additionalProperties": False,
                    "properties": {
                        "actor": {"type": "string"},
                        "event_id": {"type": "string"},
                        "event_type": {"type": "string"},
                        "occurred_at": {"type": "string"},
                        "parent_event_id": {"type": ["null", "string"]},
                        "payload": {"type": "object"},
                        "schema_version": {"minimum": 1, "type": "integer"},
                        "sequence": {"minimum": 1, "type": "integer"},
                        "task_id": {"type": "string"},
                        "trace_id": {"type": "string"},
                    },
                    "required": [
                        "actor", "event_id", "event_type", "occurred_at",
                        "parent_event_id", "payload", "schema_version",
                        "sequence", "task_id", "trace_id",
                    ],
                    "type": "object",
                },
                "type": "array",
            },
        ),
        _descriptor(
            "coding_server_info",
            "Coding service information",
            "Read the task-safe Coding Tools service identity projection.",
            "coding.read",
            (),
            task_bound=True,
            upstream_tool_name="server_info",
            coding=True,
            data_schema={
                "additionalProperties": False,
                "properties": {
                    "auth_enabled": {"type": "boolean"},
                    "network_allowed": {"type": "boolean"},
                    "ok": {"type": "boolean"},
                    "protocol_version": {"type": "string"},
                    "server": {"type": "string"},
                    "tool_count": {"minimum": 0, "type": "integer"},
                    "tools": {"items": {"type": "string"}, "type": "array"},
                    "version": {"type": "string"},
                },
                "required": ["ok", "server", "version"],
                "type": "object",
            },
        ),
        _descriptor(
            "coding_check_exec_environment",
            "Check coding environment",
            "Read the redacted task execution-environment projection.",
            "coding.read",
            (),
            task_bound=True,
            upstream_tool_name="check_exec_environment",
            coding=True,
            data_schema={
                "additionalProperties": False,
                "properties": {
                    "global_tmp_write": {"type": "string"},
                    "landlock_abi": {"type": ["integer", "null"]},
                    "landlock_enabled": {"type": "boolean"},
                    "network_allowed": {"type": "boolean"},
                    "ok": {"type": "boolean"},
                    "permission_mode": {"type": "string"},
                    "warnings": {"items": {"type": "string"}, "type": "array"},
                },
                "required": ["ok"],
                "type": "object",
            },
        ),
        _descriptor(
            "coding_read_file",
            "Read workspace file",
            "Read a bounded region of one task-relative file.",
            "coding.read",
            (
                _path_field("path", upstream_name="path"),
                _integer_field(
                    "start_line",
                    1,
                    MAX_WRAPPER_LINE_NUMBER,
                    required=False,
                    upstream_name="start_line",
                ),
                _integer_field(
                    "end_line",
                    1,
                    MAX_WRAPPER_LINE_NUMBER,
                    required=False,
                    upstream_name="end_line",
                ),
                _integer_field(
                    "max_bytes",
                    1,
                    MAX_CODE_FILE_BYTES,
                    required=False,
                    upstream_name="max_bytes",
                ),
            ),
            task_bound=True,
            upstream_tool_name="read_file",
            coding=True,
        ),
        _descriptor(
            "coding_list_dir",
            "List workspace directory",
            "List bounded entries under one task-relative directory.",
            "coding.read",
            (
                _path_field("path", allow_root=True, upstream_name="path"),
                _integer_field(
                    "max_entries",
                    1,
                    MAX_WRAPPER_LIST_RESULTS,
                    upstream_name="max_entries",
                ),
            ),
            task_bound=True,
            upstream_tool_name="list_dir",
            coding=True,
        ),
        _descriptor(
            "coding_list_files",
            "List workspace files",
            "List bounded task-relative files matching one local pattern.",
            "coding.read",
            (
                _path_field("root", allow_root=True, upstream_name="path"),
                _text_field(
                    "pattern",
                    MAX_WRAPPER_GLOB_BYTES,
                    upstream_name="glob",
                    validator=_canonical_glob,
                ),
                _integer_field(
                    "max_results",
                    1,
                    MAX_WRAPPER_LIST_RESULTS,
                    upstream_name="max_results",
                ),
            ),
            task_bound=True,
            upstream_tool_name="list_files",
            coding=True,
        ),
        _descriptor(
            "coding_search_text",
            "Search workspace text",
            "Search one task-relative root with bounded query and result limits.",
            "coding.read",
            (
                _text_field("query", MAX_WRAPPER_QUERY_BYTES, upstream_name="query"),
                _path_field("root", allow_root=True, upstream_name="path"),
                _text_field(
                    "include_glob",
                    MAX_WRAPPER_GLOB_BYTES,
                    required=False,
                    upstream_name="glob",
                    validator=_canonical_glob,
                ),
                _integer_field(
                    "max_results",
                    1,
                    MAX_WRAPPER_SEARCH_RESULTS,
                    upstream_name="max_results",
                ),
            ),
            task_bound=True,
            upstream_tool_name="search_text",
            coding=True,
        ),
        _descriptor(
            "coding_git_status",
            "Read Git status",
            "Read status for the task workspace without caller flags or cwd.",
            "coding.read",
            (),
            task_bound=True,
            upstream_tool_name="git_status",
            coding=True,
        ),
        _descriptor(
            "coding_git_diff",
            "Read Git diff",
            "Read one bounded worktree or staged diff.",
            "coding.read",
            (
                _field(
                    "mode",
                    {"enum": ["staged", "worktree"], "type": "string"},
                    _enum("staged", "worktree"),
                    upstream_name="staged",
                ),
                _path_field("path", required=False, allow_root=True, upstream_name="path"),
            ),
            task_bound=True,
            upstream_tool_name="git_diff",
            coding=True,
        ),
        _descriptor(
            "coding_git_log",
            "Read Git log",
            "Read bounded history from one exact revision and optional path.",
            "coding.read",
            (
                revision(upstream_name="ref"),
                _path_field("path", required=False, allow_root=True, upstream_name="path"),
                _integer_field("limit", 1, MAX_GIT_LOG_LIMIT, upstream_name="max_count"),
            ),
            task_bound=True,
            upstream_tool_name="git_log",
            coding=True,
        ),
        _descriptor(
            "coding_git_show",
            "Read Git object",
            "Read one exact revision with an optional task-relative path.",
            "coding.read",
            (
                revision(),
                _path_field("path", required=False, allow_root=True, upstream_name="path"),
            ),
            task_bound=True,
            upstream_tool_name="git_show",
            coding=True,
        ),
        _descriptor(
            "coding_git_blame",
            "Read Git blame",
            "Read one bounded line interval for a task-relative file.",
            "coding.read",
            (
                _path_field("path", upstream_name="path"),
                revision(),
                _integer_field(
                    "start_line",
                    1,
                    MAX_WRAPPER_LINE_NUMBER,
                    upstream_name="start_line",
                ),
                _integer_field("end_line", 1, MAX_WRAPPER_LINE_NUMBER, upstream_name="end_line"),
            ),
            task_bound=True,
            upstream_tool_name="git_blame",
            coding=True,
        ),
        _descriptor(
            "coding_view_image",
            "View workspace image",
            "Read one bounded task-relative image.",
            "coding.read",
            (
                _path_field("path", upstream_name="path"),
                _integer_field(
                    "max_decoded_bytes",
                    1,
                    MAX_TOOL_CONTENT_ITEM_BYTES,
                    upstream_name="max_bytes",
                ),
            ),
            task_bound=True,
            upstream_tool_name="view_image",
            coding=True,
        ),
    )
    if tuple(item.name for item in e3_descriptors) != E3_WRAPPER_NAMES:
        raise RuntimeError("the E3 wrapper registry is not the frozen 15-tool allowlist")
    if not enable_e4:
        return e3_descriptors

    local_writes = (
        _descriptor(
            "harness_task_create",
            "Create Harness task",
            "Create one task under the fixed project workspace mapping.",
            ("harness.task.create", "harness.write"),
            (
                _uuid_field("local_write_invocation_id"),
                _text_field("workspace_root_id", 256),
                _text_field("title", MAX_TITLE_BYTES),
                _text_field("objective", MAX_OBJECTIVE_BYTES),
                _uuid_field("parent_task_id", required=False),
                _integer_field(
                    "parent_expected_version",
                    0,
                    9_223_372_036_854_775_807,
                    required=False,
                ),
            ),
            task_bound=False,
            read_only=False,
            destructive=True,
            data_schema={
                "additionalProperties": False,
                "properties": {
                    "task_event_id": {"type": "string"},
                    "task_event_sequence": {"minimum": 1, "type": "integer"},
                    "task_id": {"type": "string"},
                    "task_status": {"const": "created", "type": "string"},
                    "task_version": {"const": 0, "type": "integer"},
                },
                "required": [
                    "task_event_id",
                    "task_event_sequence",
                    "task_id",
                    "task_status",
                    "task_version",
                ],
                "type": "object",
            },
        ),
        _descriptor(
            "harness_task_transition",
            "Transition Harness task",
            "Apply one optimistic finite status transition to an exact task.",
            "harness.write",
            (
                _uuid_field("local_write_invocation_id"),
                _uuid_field("operation_task_id"),
                _integer_field(
                    "expected_operation_task_version",
                    0,
                    9_223_372_036_854_775_807,
                ),
                _field(
                    "target_status",
                    {
                        "enum": [
                            "active",
                            "blocked",
                            "cancelled",
                            "completed",
                            "failed",
                        ],
                        "type": "string",
                    },
                    _enum(
                        "active",
                        "blocked",
                        "cancelled",
                        "completed",
                        "failed",
                    ),
                ),
            ),
            task_bound=True,
            read_only=False,
            destructive=True,
            data_schema={
                "additionalProperties": False,
                "properties": {
                    "task_event_id": {"type": "string"},
                    "task_event_sequence": {"minimum": 1, "type": "integer"},
                    "task_id": {"type": "string"},
                    "task_status": {"type": "string"},
                    "task_version": {"minimum": 1, "type": "integer"},
                },
                "required": [
                    "task_event_id",
                    "task_event_sequence",
                    "task_id",
                    "task_status",
                    "task_version",
                ],
                "type": "object",
            },
        ),
    )
    e4_coding = (
        _descriptor(
            "coding_apply_patch",
            "Apply workspace patch",
            "Apply one bounded patch to the exact task workspace.",
            "coding.mutate",
            (_text_field("patch", MAX_APPLY_PATCH_BYTES, upstream_name="patch"),),
            task_bound=True,
            upstream_tool_name="apply_patch",
            coding=True,
            read_only=False,
            destructive=True,
        ),
        _descriptor(
            "coding_exec_command",
            "Execute workspace command",
            "Start one bounded command in the exact task workspace.",
            "coding.mutate",
            (
                _text_field("command", MAX_EXEC_COMMAND_BYTES, upstream_name="cmd"),
                _integer_field(
                    "timeout_ms",
                    1,
                    MAX_EXEC_TIMEOUT_MS,
                    upstream_name="timeout_ms",
                ),
            ),
            task_bound=True,
            upstream_tool_name="exec_command",
            coding=True,
            read_only=False,
            destructive=True,
            data_schema={
                "type": [
                    "array", "boolean", "integer", "null", "number",
                    "object", "string",
                ]
            },
        ),
        _descriptor(
            "coding_read_output",
            "Read command output",
            "Read bounded incremental output from one task-bound Gateway session.",
            "coding.session",
            (
                _uuid_field("session_handle", upstream_name="output_ref"),
                _integer_field(
                    "max_bytes",
                    1,
                    MAX_TOOL_RESULT_BYTES,
                    upstream_name="limit",
                ),
            ),
            task_bound=True,
            upstream_tool_name="read_output",
            coding=True,
            read_only=True,
            destructive=False,
        ),
        _descriptor(
            "coding_kill_session",
            "Terminate command session",
            "Terminate one task-bound Gateway command session.",
            "coding.session",
            (_uuid_field("session_handle", upstream_name="session_id"),),
            task_bound=True,
            upstream_tool_name="kill_session",
            coding=True,
            read_only=False,
            destructive=True,
            data_schema={
                "type": [
                    "array", "boolean", "integer", "null", "number",
                    "object", "string",
                ]
            },
        ),
    )
    descriptors = (
        *e3_descriptors[:3],
        *local_writes,
        *e3_descriptors[3:],
        *e4_coding,
    )
    if tuple(item.name for item in descriptors) != E4_WRAPPER_NAMES:
        raise RuntimeError("the E4 wrapper registry is not the frozen allowlist")
    return descriptors


class GatewayWrapperRegistry:
    """Immutable exact-name registry; it exposes no arbitrary upstream proxy."""

    def __init__(self, descriptors: tuple[GatewayToolDescriptor, ...]) -> None:
        if (
            type(descriptors) is not tuple
            or tuple(item.name for item in descriptors)
            not in {E3_WRAPPER_NAMES, E4_WRAPPER_NAMES}
            or len({item.name for item in descriptors}) != len(descriptors)
        ):
            raise ValidationError("descriptors", "must be an exact frozen allowlist")
        self._descriptors = descriptors
        self._by_name = MappingProxyType({item.name: item for item in descriptors})

    @property
    def descriptors(self) -> tuple[GatewayToolDescriptor, ...]:
        return self._descriptors

    def descriptor(self, name: str) -> GatewayToolDescriptor:
        try:
            return self._by_name[name]
        except (KeyError, TypeError):
            raise IngressError(IngressFailureCode.INVALID_TOOL) from None

    def validate(self, name: str, arguments: object) -> ValidatedWrapperCall:
        return self.descriptor(name).validate_arguments(arguments)


def _verify_e2_policy(descriptors: tuple[GatewayToolDescriptor, ...]) -> None:
    policy_path = (
        Path(__file__).resolve().parents[1]
        / "tools"
        / "data"
        / "coding-tools-vps.policy.json"
    )
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        wrappers = policy["wrappers"]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("the reviewed E2 policy is unavailable or malformed") from exc
    if not isinstance(wrappers, list):
        raise RuntimeError("the reviewed E2 wrapper policy is malformed")
    coding = tuple(item for item in descriptors if item.upstream_tool_name is not None)
    selected = [
        item
        for item in wrappers
        if isinstance(item, dict)
        and item.get("wrapper_name") in {descriptor.name for descriptor in coding}
    ]
    by_name = {
        cast(str, item.get("wrapper_name")): item
        for item in selected
        if isinstance(item.get("wrapper_name"), str)
    }
    if set(by_name) != {item.name for item in coding}:
        raise RuntimeError("the local wrappers differ from the reviewed adapter policy")
    common = {item.name for item in _CODING_COMMON_FIELDS}
    for descriptor in coding:
        wrapper = by_name[descriptor.name]
        projection = wrapper.get("argument_projection")
        if not isinstance(projection, list) or any(
            not isinstance(item, dict)
            or set(item) != {"local_name", "transform", "upstream_name"}
            or item.get("transform") not in {
                "identity",
                "session_handle_to_upstream_session_id",
                "session_handle_to_upstream_output_ref",
                "git_diff_mode_to_flags",
            }
            or not isinstance(item.get("local_name"), str)
            or not isinstance(item.get("upstream_name"), str)
            for item in projection
        ):
            raise RuntimeError("the reviewed E2 argument projection is malformed")
        policy_projection = {
            cast(str, item["local_name"]): cast(str, item["upstream_name"])
            for item in projection
        }
        local_projection = {
            spec.name: cast(str, spec.upstream_name)
            for spec in descriptor._field_specs
            if spec.name not in common and spec.upstream_name is not None
        }
        if (
            descriptor.required_scopes != (wrapper.get("required_scope"),)
            or descriptor.upstream_tool_name != wrapper.get("upstream_tool_name")
            or wrapper.get("delivery_phase")
            != (
                "e4_mutating_alpha"
                if descriptor.name in E4_WRAPPER_NAMES[-4:]
                else "e3_read_only"
            )
            or wrapper.get("effect")
            != (
                "mutating"
                if descriptor.name in {"coding_apply_patch", "coding_exec_command"}
                else "session_control"
                if descriptor.name == "coding_kill_session"
                else "read_only"
            )
            or wrapper.get("activation")
            != (
                "e4_reserved"
                if descriptor.name in E4_WRAPPER_NAMES[-4:]
                else "e2_active"
            )
            or len(policy_projection) != len(projection)
            or local_projection != policy_projection
        ):
            raise RuntimeError(
                f"local wrapper projection differs from E2 policy: {descriptor.name}"
            )


def build_gateway_wrapper_registry(*, enable_e4: bool = False) -> GatewayWrapperRegistry:
    if type(enable_e4) is not bool:
        raise ValidationError("enable_e4", "must be boolean")
    descriptors = _build_descriptors(enable_e4=enable_e4)
    _verify_e2_policy(descriptors)
    return GatewayWrapperRegistry(descriptors)


__all__ = [
    "E3_WRAPPER_NAMES",
    "E4_WRAPPER_NAMES",
    "GatewayToolDescriptor",
    "GatewayWrapperRegistry",
    "ValidatedWrapperCall",
    "build_gateway_wrapper_registry",
    "canonical_task_relative_path",
    "validate_git_revision",
]
