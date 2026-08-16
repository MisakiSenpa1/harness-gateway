"""Task-safe projection of Coding Tools results before durable digesting."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlsplit
from urllib.request import url2pathname

from harness_gateway.core.contracts import (
    ToolAudioContent,
    ToolEmbeddedBlobResourceContent,
    ToolEmbeddedTextResourceContent,
    ToolImageContent,
    ToolResourceLinkContent,
    ToolResult,
    ToolTextContent,
    ValidationError,
    canonicalize_tool_json,
)
from harness_gateway.core.tasks import normalize_workspace_root
from harness_gateway.tools.session_runtime import SessionRuntimeEntry, SessionRuntimeRegistry


_SECRET_KEYS = frozenset(
    {
        "api_key",
        "authorization",
        "cookie",
        "credential",
        "credentials",
        "password",
        "secret",
        "secrets",
        "token",
    }
)
_ENVIRONMENT_KEYS = frozenset(
    {
        "cache_dir",
        "cwd",
        "default_cwd",
        "env",
        "environment",
        "headers",
        "home",
        "runtime_dir",
        "tmp",
        "tmpdir",
        "workspace",
        "workspace_root",
    }
)
_UNSAFE_KEYS = _SECRET_KEYS | _ENVIRONMENT_KEYS | frozenset(
    {"_meta", "meta", "output_ref", "session_id"}
)
_PATH_VALUE_KEYS = frozenset({"directory", "file", "path", "root"})
_SAFE_SERVER_INFO_KEYS = frozenset(
    {
        "auth_enabled",
        "network_allowed",
        "ok",
        "protocol_version",
        "server",
        "tool_count",
        "tools",
        "version",
    }
)
_SAFE_EXEC_ENV_KEYS = frozenset(
    {
        "global_tmp_write",
        "landlock_abi",
        "landlock_enabled",
        "network_allowed",
        "ok",
        "permission_mode",
        "warnings",
    }
)


def _canonical(value: object) -> str:
    return canonicalize_tool_json(value, maximum_bytes=1_048_576)


def _gateway_payload(data: object) -> dict[str, object]:
    return {"data": data, "result_schema_version": 1}


class GatewayResultProjector:
    """Remove host and transport details before the Broker hashes a result."""

    def __init__(self, *, workspace_root: str, operation_task_id: str) -> None:
        self._workspace_root = normalize_workspace_root(workspace_root)
        self._workspace_path = Path(self._workspace_root)
        self._task_id = operation_task_id

    def project(self, wrapper_name: str, result: ToolResult) -> ToolResult:
        if not isinstance(wrapper_name, str) or not wrapper_name:
            raise ValidationError("wrapper_name", "must be nonempty text")
        if not isinstance(result, ToolResult):
            raise ValidationError("result", "must be a ToolResult")

        if wrapper_name == "coding_server_info":
            return self._project_summary(
                result,
                _SAFE_SERVER_INFO_KEYS,
                required_keys=frozenset({"ok", "server", "version"}),
            )
        if wrapper_name == "coding_check_exec_environment":
            return self._project_summary(
                result,
                _SAFE_EXEC_ENV_KEYS,
                required_keys=frozenset({"ok"}),
            )

        structured = self._structured_value(result)
        projected_structured = (
            None if structured is None else self._sanitize_value(structured)
        )
        content = [self._project_content(item) for item in result.content]
        if projected_structured is not None:
            content.append(ToolTextContent(_canonical(projected_structured)))
        projected_payload = _gateway_payload(projected_structured)
        return ToolResult(
            content=tuple(content),
            is_error=result.is_error,
            structured_content_json=_canonical(projected_payload),
            metadata_json=None,
        )

    def _project_summary(
        self,
        result: ToolResult,
        allowed_keys: frozenset[str],
        *,
        required_keys: frozenset[str],
    ) -> ToolResult:
        value = self._structured_value(result)
        if not isinstance(value, dict):
            raise ValidationError(
                "result", "summary wrapper requires structured object content"
            )
        projected = {
            key: self._sanitize_value(value[key], key=key)
            for key in sorted(value)
            if key in allowed_keys
        }
        if not required_keys.issubset(projected):
            raise ValidationError("result", "summary projection is incomplete")
        canonical = _canonical(_gateway_payload(projected))
        return ToolResult(
            content=(ToolTextContent(canonical),),
            is_error=result.is_error,
            structured_content_json=canonical,
            metadata_json=None,
        )

    @staticmethod
    def _structured_value(result: ToolResult) -> object | None:
        if result.structured_content_json is None:
            return None
        return json.loads(result.structured_content_json)

    def _project_content(self, item: object):
        if isinstance(item, ToolTextContent):
            return ToolTextContent(item.text)
        if isinstance(item, ToolImageContent):
            return ToolImageContent(item.data_base64, item.mime_type)
        if isinstance(item, ToolAudioContent):
            return ToolAudioContent(item.data_base64, item.mime_type)
        if isinstance(item, ToolResourceLinkContent):
            return ToolResourceLinkContent(
                uri=self._sanitize_uri(item.uri),
                name=item.name,
                title=item.title,
                description=(
                    None
                    if item.description is None
                    else item.description
                ),
                mime_type=item.mime_type,
                size=item.size,
            )
        if isinstance(item, ToolEmbeddedTextResourceContent):
            return ToolEmbeddedTextResourceContent(
                uri=self._sanitize_uri(item.uri),
                text=item.text,
                mime_type=item.mime_type,
            )
        if isinstance(item, ToolEmbeddedBlobResourceContent):
            return ToolEmbeddedBlobResourceContent(
                uri=self._sanitize_uri(item.uri),
                blob_base64=item.blob_base64,
                mime_type=item.mime_type,
            )
        raise ValidationError("content", "uses an unsupported result item")

    def _sanitize_value(self, value: object, *, key: str | None = None) -> object:
        if isinstance(value, dict):
            return {
                child_key: self._sanitize_value(
                    value[child_key], key=child_key
                )
                for child_key in sorted(value)
                if isinstance(child_key, str)
                and child_key.casefold() not in _UNSAFE_KEYS
            }
        if isinstance(value, list):
            return [self._sanitize_value(item, key=key) for item in value]
        if isinstance(value, str):
            if key is not None and key.casefold() in _PATH_VALUE_KEYS:
                relative = self._relative_path(value)
                if relative is not None:
                    return relative
                if self._is_canonical_relative(value):
                    return value
                return "[redacted-path]"
            return value
        return value

    @staticmethod
    def _is_canonical_relative(value: str) -> bool:
        if (
            not value
            or "\x00" in value
            or "\\" in value
            or ":" in value
            or value.startswith("/")
        ):
            return False
        path = PurePosixPath(value)
        return (
            path.as_posix() == value
            and all(part not in {"", ".", ".."} for part in path.parts)
        )

    def _relative_path(self, value: str) -> str | None:
        try:
            path = Path(value)
            relative = path.resolve(strict=False).relative_to(
                self._workspace_path.resolve(strict=False)
            )
        except (OSError, ValueError):
            return None
        posix = PurePosixPath(relative.as_posix()).as_posix()
        return "." if posix == "." else posix

    def _sanitize_uri(self, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme != "file":
            return "harness://redacted/resource"
        relative = self._relative_path(url2pathname(parsed.path))
        if relative is None:
            return "harness://redacted/resource"
        return f"harness://task/{self._task_id}/{quote(relative)}"


class ProjectingToolAdapter:
    """Adapter decorator that guarantees projection precedes Broker commit."""

    def __init__(
        self,
        adapter: object,
        *,
        workspace_root: str,
        operation_task_id: str,
        session_runtime: SessionRuntimeRegistry | None = None,
        enable_e4_session_tools: bool = False,
    ) -> None:
        dispatch = getattr(adapter, "dispatch", None)
        adapter_id = getattr(adapter, "adapter_id", None)
        if not callable(dispatch) or adapter_id is None:
            raise ValueError("adapter must expose adapter_id and dispatch")
        self._adapter = adapter
        self.adapter_id = adapter_id
        self._operation_task_id = operation_task_id
        self._session_runtime = session_runtime
        self._enable_e4_session_tools = enable_e4_session_tools
        configure = getattr(adapter, "configure_e4_session_tools", None)
        if enable_e4_session_tools:
            if session_runtime is None or not callable(configure):
                raise ValueError("adapter has no E4 session runtime")
            configure(
                enabled=True,
                session_resolver=session_runtime.resolve,
            )
        self._projector = GatewayResultProjector(
            workspace_root=workspace_root,
            operation_task_id=operation_task_id,
        )

    def dispatch(self, **kwargs: object):
        from harness_gateway.tools.broker import ToolAdapterResult

        observation = self._adapter.dispatch(**kwargs)
        tool_name = kwargs.get("tool_name")
        if not isinstance(tool_name, str):
            raise ValidationError("tool_name", "must be text")
        result = (
            observation
            if isinstance(observation, ToolResult)
            else observation.result
            if isinstance(observation, ToolAdapterResult)
            else None
        )
        if result is None:
            raise ValidationError("result", "adapter returned an unsupported result")
        result, _entry = self._project_session_result(tool_name, result, kwargs)
        if isinstance(observation, ToolResult):
            return self._projector.project(tool_name, result)
        if isinstance(observation, ToolAdapterResult):
            return ToolAdapterResult(
                result=self._projector.project(tool_name, result),
                http_status_class=observation.http_status_class,
                upstream_session_id_sha256=(
                    observation.upstream_session_id_sha256
                ),
                json_rpc_id_sha256=observation.json_rpc_id_sha256,
            )
        raise ValidationError("result", "adapter returned an unsupported result")

    @staticmethod
    def _find_raw_session_id(value: object) -> str | None:
        found: list[str] = []

        def walk(item: object) -> None:
            if isinstance(item, Mapping):
                for key, child in item.items():
                    if key == "session_id":
                        if not isinstance(child, str) or not child:
                            raise ValidationError("session_id", "is malformed")
                        found.append(child)
                    else:
                        walk(child)
            elif isinstance(item, list):
                for child in item:
                    walk(child)

        walk(value)
        if not found:
            return None
        if len(set(found)) != 1:
            raise ValidationError("session_id", "is ambiguous")
        return found[0]

    @classmethod
    def _replace_session_id(
        cls, value: object, *, raw_session_id: str, session_handle: str
    ) -> object:
        if isinstance(value, Mapping):
            projected: dict[str, object] = {}
            for key, child in value.items():
                if key == "session_id":
                    if child != raw_session_id:
                        raise ValidationError("session_id", "changed during projection")
                    projected["session_handle"] = session_handle
                else:
                    projected[str(key)] = cls._replace_session_id(
                        child,
                        raw_session_id=raw_session_id,
                        session_handle=session_handle,
                    )
            return projected
        if isinstance(value, list):
            return [
                cls._replace_session_id(
                    item,
                    raw_session_id=raw_session_id,
                    session_handle=session_handle,
                )
                for item in value
            ]
        if isinstance(value, str):
            return value.replace(raw_session_id, session_handle)
        return value

    def _project_session_result(
        self,
        tool_name: str,
        result: ToolResult,
        kwargs: Mapping[str, object],
    ) -> tuple[ToolResult, SessionRuntimeEntry | None]:
        if not self._enable_e4_session_tools or self._session_runtime is None:
            return result, None
        structured = GatewayResultProjector._structured_value(result)
        raw_session_id: str | None = None
        session_handle: str | None = None
        entry: SessionRuntimeEntry | None = None
        if tool_name == "coding_exec_command":
            raw_session_id = self._find_raw_session_id(structured)
            invocation = kwargs.get("invocation")
            root_id = getattr(invocation, "invocation_id", None)
            if raw_session_id is not None:
                if not isinstance(root_id, str):
                    raise ValidationError("invocation", "has no root identity")
                entry = self._session_runtime.register(
                    operation_task_id=self._operation_task_id,
                    root_invocation_id=root_id,
                    raw_upstream_session_id=raw_session_id,
                )
                session_handle = entry.session_handle
        elif tool_name in {"coding_read_output", "coding_kill_session"}:
            arguments_json = kwargs.get("arguments_json")
            try:
                arguments = json.loads(arguments_json) if isinstance(arguments_json, str) else None
            except (TypeError, ValueError, json.JSONDecodeError):
                arguments = None
            if not isinstance(arguments, dict) or not isinstance(
                arguments.get("session_handle"), str
            ):
                raise ValidationError("session_handle", "is unavailable")
            session_handle = arguments["session_handle"]
            raw_session_id = self._session_runtime.resolve(
                session_handle, self._operation_task_id
            )
            entry = self._session_runtime.entry(session_handle)
        if raw_session_id is None or session_handle is None:
            return result, entry
        projected_structured = self._replace_session_id(
            structured,
            raw_session_id=raw_session_id,
            session_handle=session_handle,
        )
        projected_content = tuple(
            ToolTextContent(item.text.replace(raw_session_id, session_handle))
            if isinstance(item, ToolTextContent)
            else item
            for item in result.content
        )
        return (
            ToolResult(
                content=projected_content,
                is_error=result.is_error,
                structured_content_json=(
                    None if structured is None else _canonical(projected_structured)
                ),
                metadata_json=result.metadata_json,
            ),
            entry,
        )


__all__ = ["GatewayResultProjector", "ProjectingToolAdapter"]
