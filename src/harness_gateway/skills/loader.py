"""Bounded, deterministic and fail-closed V2.2 skill source loader.

The generic traversal policy in this module never operates on absolute child
paths.  Host adapters expose only an anchor open and parent-handle-relative
operations.  A second complete pass is represented by a one-shot callback so
storage can invoke it synchronously inside its owned write transaction.
"""

from __future__ import annotations

import hashlib
import re
import threading
import unicodedata
from collections import deque
from dataclasses import dataclass
from typing import Iterator, Protocol, runtime_checkable

from harness_gateway.core.contracts import (
    MAX_SKILL_DIRECTORIES,
    MAX_SKILL_DIRECTORY_ENTRIES,
    MAX_SKILL_DISCOVERY_DEPTH,
    MAX_SKILL_FILES,
    MAX_SKILL_FRONT_MATTER_BYTES,
    MAX_SKILL_NAME_BYTES,
    MAX_SKILL_PERMISSION_DECLARATIONS,
    MAX_SKILL_SOURCE_BYTES,
    MAX_SKILL_SOURCE_RELATIVE_PATH_BYTES,
    SKILL_METADATA_SCHEMA_VERSION,
    SkillDescriptor,
    SkillFailureCode,
    SkillPermission,
    SkillRegistryError,
    SkillScope,
    ValidationError,
    canonicalize_skill_metadata,
    skill_snapshot_id,
    skill_semver_sort_key,
    skill_source_content_sha256,
    validate_skill_description,
    validate_skill_source_relative_path,
    validate_skill_version,
)

from .config import (
    LINUX_PLATFORM,
    SUPPORTED_SKILL_PLATFORM_FAMILIES,
    WINDOWS_PLATFORM,
    SkillRegistryConfiguration,
    SkillRootConfiguration,
    native_skill_platform_family,
    validate_absolute_skill_path,
)


_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_PERMISSION_ORDER = tuple(SkillPermission)
_PERMISSION_INDEX = {permission: index for index, permission in enumerate(_PERMISSION_ORDER)}
_METADATA_KEYS = (
    "schema-version",
    "name",
    "version",
    "description",
    "permissions",
)


def _error(code: SkillFailureCode, message: str) -> SkillRegistryError:
    return SkillRegistryError(code, message)


def _is_forbidden_text_codepoint(character: str) -> bool:
    value = ord(character)
    return (
        value == 0xFEFF
        or 0xD800 <= value <= 0xDFFF
        or 0x00 <= value <= 0x1F
        or 0x7F <= value <= 0x9F
    )


def _validate_semver_text(version: str) -> None:
    try:
        validate_skill_version(version)
    except ValidationError as exc:
        raise _error(SkillFailureCode.INVALID_VERSION, "skill version is invalid") from exc


def canonical_skill_metadata_json(
    *,
    name: str,
    version: str,
    description: str,
    permissions: tuple[SkillPermission, ...],
) -> str:
    """Return the frozen metadata-only canonical JSON representation."""

    try:
        return canonicalize_skill_metadata(
            name=name,
            version=version,
            description=description,
            permissions=permissions,
        )
    except ValidationError as exc:
        raise _error(
            SkillFailureCode.INVALID_METADATA_VALUE,
            "skill metadata is invalid",
        ) from exc


def _snapshot_sha256(
    *,
    name: str,
    version: str,
    description: str,
    permissions: tuple[SkillPermission, ...],
    scope: SkillScope,
    source_relative_path: str,
    markdown_content: str,
) -> str:
    try:
        return skill_snapshot_id(
            name=name,
            version=version,
            description=description,
            scope=scope,
            source_relative_path=source_relative_path,
            permissions=permissions,
            markdown_content=markdown_content,
        )
    except ValidationError as exc:
        raise _error(
            SkillFailureCode.INVALID_METADATA_VALUE,
            "skill snapshot identity input is invalid",
        ) from exc


def _metadata_line(lines: list[str], index: int, key: str) -> str:
    if index >= len(lines):
        raise _error(
            SkillFailureCode.INVALID_METADATA_DELIMITER,
            "skill front matter is incomplete",
        )
    line = lines[index]
    prefix = f"{key}: "
    if line.startswith(prefix):
        value = line[len(prefix) :]
        if value:
            return value
        raise _error(SkillFailureCode.INVALID_METADATA_VALUE, "skill metadata value is empty")
    key_match = re.match(r"^([A-Za-z0-9_-]+):", line)
    if key_match is not None:
        actual = key_match.group(1)
        if actual in _METADATA_KEYS:
            if any(
                previous == actual or previous.startswith(f"{actual}: ")
                for previous in lines[:index]
            ):
                raise _error(
                    SkillFailureCode.DUPLICATE_METADATA_KEY,
                    "skill metadata key is duplicated",
                )
            raise _error(
                SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
                "skill metadata keys are not in canonical order",
            )
        raise _error(SkillFailureCode.UNKNOWN_METADATA_KEY, "skill metadata key is unknown")
    raise _error(
        SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
        "skill metadata uses an unsupported structure",
    )


def _reject_unsupported_scalar_structure(value: str) -> None:
    stripped = value.strip()
    if (
        not stripped
        or stripped.startswith(("&", "*", "!", "{", "[", ">", "|", "<<:"))
        or (len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {"'", '"'})
    ):
        raise _error(
            SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
            "skill metadata uses an unsupported scalar structure",
        )


def parse_skill_source(
    raw_source: object,
    *,
    scope: SkillScope,
    source_relative_path: str,
) -> SkillDescriptor:
    """Parse exact bounded bytes through the restricted line state machine."""

    if not isinstance(raw_source, bytes):
        raise _error(SkillFailureCode.INVALID_CONTRACT, "skill source must be bytes")
    if len(raw_source) > MAX_SKILL_SOURCE_BYTES:
        raise _error(SkillFailureCode.SOURCE_TOO_LARGE, "skill source exceeds the byte limit")
    if raw_source.startswith(b"\xef\xbb\xbf"):
        raise _error(SkillFailureCode.INVALID_UTF8, "skill source must not contain a BOM")
    try:
        decoded = raw_source.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise _error(
            SkillFailureCode.INVALID_UTF8,
            "skill source is not strict UTF-8",
        ) from exc
    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    try:
        normalized_bytes = normalized.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise _error(
            SkillFailureCode.INVALID_UTF8,
            "skill source is not strict UTF-8",
        ) from exc
    if len(normalized_bytes) > MAX_SKILL_SOURCE_BYTES:
        raise _error(
            SkillFailureCode.SOURCE_TOO_LARGE,
            "normalized skill source exceeds the byte limit",
        )
    if "\x00" in normalized or "\ufeff" in normalized:
        raise _error(SkillFailureCode.INVALID_UTF8, "skill source contains a forbidden code point")
    if not normalized.startswith("---\n"):
        raise _error(
            SkillFailureCode.INVALID_METADATA_DELIMITER,
            "skill front matter must begin on the first line",
        )

    # Front-matter lines exclude LF; the body is sliced from the original
    # normalized string so every Markdown byte, including a final LF, survives.
    cursor = 4
    lines: list[str] = []
    closing_end = -1
    while cursor <= len(normalized):
        newline = normalized.find("\n", cursor)
        if newline < 0:
            raise _error(
                SkillFailureCode.INVALID_METADATA_DELIMITER,
                "skill front matter has no terminating delimiter",
            )
        line = normalized[cursor:newline]
        if line == "---":
            closing_end = newline + 1
            break
        lines.append(line)
        cursor = newline + 1
    if closing_end < 0:
        raise _error(
            SkillFailureCode.INVALID_METADATA_DELIMITER,
            "skill front matter has no terminating delimiter",
        )
    front_matter = normalized[:closing_end]
    if len(front_matter.encode("utf-8")) > MAX_SKILL_FRONT_MATTER_BYTES:
        raise _error(
            SkillFailureCode.INVALID_METADATA_VALUE,
            "skill front matter exceeds the byte limit",
        )
    body = normalized[closing_end:]
    if not body or not body.strip():
        raise _error(SkillFailureCode.INVALID_METADATA_VALUE, "skill Markdown body is empty")

    schema = _metadata_line(lines, 0, "schema-version")
    name = _metadata_line(lines, 1, "name")
    version = _metadata_line(lines, 2, "version")
    description = _metadata_line(lines, 3, "description")
    for scalar in (schema, name, version, description):
        _reject_unsupported_scalar_structure(scalar)
    if schema != str(SKILL_METADATA_SCHEMA_VERSION):
        raise _error(
            SkillFailureCode.INVALID_METADATA_VALUE,
            "skill metadata schema version is invalid",
        )
    try:
        name_bytes = name.encode("ascii", "strict")
    except UnicodeEncodeError as exc:
        raise _error(SkillFailureCode.INVALID_NAME, "skill name is invalid") from exc
    if (
        not 1 <= len(name_bytes) <= MAX_SKILL_NAME_BYTES
        or _NAME_PATTERN.fullmatch(name) is None
    ):
        raise _error(SkillFailureCode.INVALID_NAME, "skill name is invalid")
    _validate_semver_text(version)
    try:
        validate_skill_description(description)
    except ValidationError as exc:
        raise _error(
            SkillFailureCode.INVALID_METADATA_VALUE,
            "skill description is invalid",
        ) from exc

    if len(lines) < 5:
        raise _error(
            SkillFailureCode.INVALID_METADATA_DELIMITER,
            "skill front matter is incomplete",
        )
    permissions: tuple[SkillPermission, ...]
    permission_line = lines[4]
    if permission_line == "permissions: []":
        if len(lines) != 5:
            extra = lines[5]
            if re.match(r"^[A-Za-z0-9_-]+:", extra):
                key = extra.split(":", 1)[0]
                code = (
                    SkillFailureCode.DUPLICATE_METADATA_KEY
                    if key in _METADATA_KEYS
                    else SkillFailureCode.UNKNOWN_METADATA_KEY
                )
                raise _error(code, "skill metadata contains an extra key")
            raise _error(
                SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
                "skill metadata uses an unsupported structure",
            )
        permissions = ()
    elif permission_line == "permissions:":
        declarations = lines[5:]
        if not declarations:
            raise _error(SkillFailureCode.INVALID_PERMISSION, "skill permission list is empty")
        if len(declarations) > MAX_SKILL_PERMISSION_DECLARATIONS:
            raise _error(
                SkillFailureCode.INVALID_PERMISSION,
                "skill permission declaration count exceeds the limit",
            )
        parsed: list[SkillPermission] = []
        for declaration in declarations:
            key_match = re.match(r"^([A-Za-z0-9_-]+):", declaration)
            if key_match is not None:
                code = (
                    SkillFailureCode.DUPLICATE_METADATA_KEY
                    if key_match.group(1) in _METADATA_KEYS
                    else SkillFailureCode.UNKNOWN_METADATA_KEY
                )
                raise _error(code, "skill metadata contains an extra key")
            if not declaration.startswith("  - ") or declaration == "  - ":
                raise _error(
                    SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
                    "skill permissions use an unsupported structure",
                )
            value = declaration[4:]
            _reject_unsupported_scalar_structure(value)
            if any(character.isspace() for character in value):
                raise _error(
                    SkillFailureCode.INVALID_PERMISSION,
                    "skill permission is invalid",
                )
            try:
                permission = SkillPermission(value)
            except (TypeError, ValueError) as exc:
                raise _error(
                    SkillFailureCode.INVALID_PERMISSION,
                    "skill permission is invalid",
                ) from exc
            if permission in parsed:
                raise _error(
                    SkillFailureCode.DUPLICATE_PERMISSION,
                    "skill permission is duplicated",
                )
            parsed.append(permission)
        permissions = tuple(parsed)
        if tuple(sorted(permissions, key=_PERMISSION_INDEX.__getitem__)) != permissions:
            raise _error(
                SkillFailureCode.INVALID_PERMISSION,
                "skill permissions are not in canonical order",
            )
    else:
        if permission_line.startswith("permissions:"):
            raise _error(
                SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
                "skill permissions use an unsupported structure",
            )
        _metadata_line(lines, 4, "permissions")
        raise AssertionError("unreachable")

    if not isinstance(scope, SkillScope):
        raise _error(SkillFailureCode.INVALID_SCOPE, "skill scope is invalid")
    try:
        validate_skill_source_relative_path(source_relative_path)
    except ValidationError as exc:
        raise _error(SkillFailureCode.INVALID_CONTRACT, "skill source path is invalid") from exc

    try:
        source_digest = skill_source_content_sha256(
            name=name,
            version=version,
            description=description,
            permissions=permissions,
            markdown_content=body,
        )
    except ValidationError as exc:
        raise _error(
            SkillFailureCode.INVALID_METADATA_VALUE,
            "skill source identity input is invalid",
        ) from exc
    if source_digest != hashlib.sha256(normalized_bytes).hexdigest():
        raise _error(
            SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
            "skill front matter is not in the canonical restricted form",
        )
    snapshot_id = _snapshot_sha256(
        name=name,
        version=version,
        description=description,
        permissions=permissions,
        scope=scope,
        source_relative_path=source_relative_path,
        markdown_content=body,
    )
    try:
        return SkillDescriptor(
            snapshot_id=snapshot_id,
            metadata_schema_version=SKILL_METADATA_SCHEMA_VERSION,
            name=name,
            version=version,
            description=description,
            scope=scope,
            source_relative_path=source_relative_path,
            permissions=permissions,
            source_content_sha256=source_digest,
            markdown_content=body,
        )
    except ValidationError as exc:
        raise _error(
            SkillFailureCode.INVALID_CONTRACT,
            "parsed skill descriptor violates its contract",
        ) from exc


@dataclass(frozen=True, slots=True)
class FilesystemIdentity:
    """Stable non-path identity captured from an already opened handle."""

    platform_family: str
    volume_identity: str
    file_identity: str
    file_type: str
    link_count: int
    size: int
    modified_ns: int
    changed_ns: int

    @property
    def physical_key(self) -> tuple[str, str, str]:
        return (self.platform_family, self.volume_identity, self.file_identity)


def _same_stable_identity(left: FilesystemIdentity, right: FilesystemIdentity) -> bool:
    return left.physical_key == right.physical_key and left.file_type == right.file_type


@dataclass(frozen=True, slots=True)
class FilesystemDirectoryName:
    """One exact enumerated name and optional host-reported alternate name."""

    name: str
    alternate_name: str | None = None


class _FilesystemFailure(Exception):
    """Private adapter signal translated at the loader boundary."""

    def __init__(
        self,
        code: SkillFailureCode,
        message: str,
        cause: BaseException | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.cause = cause
        super().__init__(message)


@runtime_checkable
class SecureFilesystemAdapter(Protocol):
    """Minimal no-follow, parent-handle-relative host capability."""

    platform_family: str

    def probe(self) -> None: ...

    def open_anchor(self, anchor: str) -> object: ...

    def enumerate_directory(self, handle: object) -> Iterator[FilesystemDirectoryName]: ...

    def open_directory(self, parent: object, name: str) -> object: ...

    def open_entry(self, parent: object, name: str) -> object: ...

    def identity(self, handle: object) -> FilesystemIdentity: ...

    def read_file(self, handle: object, maximum_bytes: int) -> bytes: ...

    def close(self, handle: object) -> None: ...


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    root_id: str
    relative_path: str
    entry_type: str
    identity: FilesystemIdentity


@dataclass(frozen=True, slots=True)
class ManifestDirectory:
    root_id: str
    relative_path: str
    depth: int
    identity: FilesystemIdentity
    entries: tuple[ManifestEntry, ...]


@dataclass(frozen=True, slots=True)
class ManifestCandidate:
    root_id: str
    relative_path: str
    identity: FilesystemIdentity
    size: int
    source_content_sha256: str


@dataclass(frozen=True, slots=True)
class DiscoveryManifest:
    directories: tuple[ManifestDirectory, ...]
    candidates: tuple[ManifestCandidate, ...]


@dataclass(frozen=True, slots=True)
class PreparedSkillRoot:
    configured_root_id: str
    configured_root_sha256: str
    scope: SkillScope
    identity: FilesystemIdentity


@dataclass(frozen=True, slots=True)
class PreparedSkillSource:
    configured_root_id: str
    configured_root_sha256: str
    descriptor: SkillDescriptor


@dataclass(frozen=True, slots=True)
class PreparedSkillRegistry:
    configuration_sha256: str
    project_root_identity: FilesystemIdentity
    roots: tuple[PreparedSkillRoot, ...]
    sources: tuple[PreparedSkillSource, ...]
    manifest: DiscoveryManifest


@dataclass(slots=True)
class _Counters:
    directories: int = 0
    entries: int = 0
    files: int = 0

    def directory(self) -> None:
        self.directories += 1
        if self.directories > MAX_SKILL_DIRECTORIES:
            raise _error(
                SkillFailureCode.DIRECTORY_LIMIT_EXCEEDED,
                "skill discovery directory limit exceeded",
            )

    def entry(self) -> None:
        self.entries += 1
        if self.entries > MAX_SKILL_DIRECTORY_ENTRIES:
            raise _error(
                SkillFailureCode.ENTRY_LIMIT_EXCEEDED,
                "skill discovery entry limit exceeded",
            )

    def file(self) -> None:
        self.files += 1
        if self.files > MAX_SKILL_FILES:
            raise _error(
                SkillFailureCode.FILE_LIMIT_EXCEEDED,
                "skill source file limit exceeded",
            )


@dataclass(slots=True)
class _OpenedRoot:
    configuration: SkillRootConfiguration
    handle: object
    identity: FilesystemIdentity
    anchor: object | None


def _translate_filesystem_failure(
    failure: _FilesystemFailure,
    *,
    root: bool,
) -> SkillRegistryError:
    code = failure.code
    if root and code is SkillFailureCode.SOURCE_MISSING:
        code = SkillFailureCode.ROOT_MISSING
    elif root and code is SkillFailureCode.SOURCE_UNREADABLE:
        code = SkillFailureCode.ROOT_UNREADABLE
    error = _error(code, failure.message)
    if failure.cause is not None:
        error.__cause__ = failure.cause
    return error


def _validate_entry_name(name: object) -> tuple[str, bytes, str]:
    if not isinstance(name, str):
        raise _error(
            SkillFailureCode.INVALID_UTF8,
            "filesystem entry name is not strict UTF-8",
        )
    try:
        encoded = name.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise _error(
            SkillFailureCode.INVALID_UTF8,
            "filesystem entry name is not strict UTF-8",
        ) from exc
    if (
        not encoded
        or len(encoded) > MAX_SKILL_SOURCE_RELATIVE_PATH_BYTES
        or name != unicodedata.normalize("NFC", name)
        or "/" in name
        or "\\" in name
        or any(_is_forbidden_text_codepoint(character) for character in name)
    ):
        raise _error(SkillFailureCode.PATH_ESCAPE, "filesystem entry name is not canonical")
    collision_key = unicodedata.normalize("NFC", name.casefold())
    return name, encoded, collision_key


def _enumerated_names(
    adapter: SecureFilesystemAdapter,
    handle: object,
    counters: _Counters,
) -> tuple[FilesystemDirectoryName, ...]:
    retained: list[tuple[bytes, FilesystemDirectoryName, str]] = []
    collision_keys: set[str] = set()
    try:
        iterator = adapter.enumerate_directory(handle)
        for entry in iterator:
            # Kernel pseudo-entries are excluded before the published counter.
            if entry.name in (".", ".."):
                continue
            counters.entry()
            name, encoded, collision = _validate_entry_name(entry.name)
            if collision in collision_keys:
                raise _error(
                    SkillFailureCode.PATH_ALIAS_COLLISION,
                    "filesystem entry names collide under the canonical key",
                )
            collision_keys.add(collision)
            if entry.alternate_name is not None and entry.alternate_name not in (
                "",
                name,
            ):
                _validate_entry_name(entry.alternate_name)
            retained.append(
                (
                    encoded,
                    FilesystemDirectoryName(name, entry.alternate_name),
                    collision,
                )
            )
    except _FilesystemFailure as failure:
        raise _translate_filesystem_failure(failure, root=False) from failure.cause
    retained.sort(key=lambda item: item[0])
    return tuple(item[1] for item in retained)


def _find_exact_component(
    adapter: SecureFilesystemAdapter,
    parent: object,
    expected: str,
    counters: _Counters,
) -> str:
    expected_name, _, expected_collision = _validate_entry_name(expected)
    exact: str | None = None
    alias = False
    for entry in _enumerated_names(adapter, parent, counters):
        _, _, collision = _validate_entry_name(entry.name)
        if entry.name == expected_name:
            exact = entry.name
        elif collision == expected_collision:
            alias = True
        elif entry.alternate_name not in (None, ""):
            alternate, _, alternate_collision = _validate_entry_name(
                entry.alternate_name
            )
            if (
                alternate == expected_name
                or alternate_collision == expected_collision
            ):
                alias = True
    if exact is None:
        if alias:
            raise _error(
                SkillFailureCode.PATH_ALIAS_COLLISION,
                "configured path component uses a filesystem alias",
            )
        raise _error(SkillFailureCode.ROOT_MISSING, "configured path component is missing")
    return exact


def _close_quietly(adapter: SecureFilesystemAdapter, handle: object | None) -> None:
    if handle is None:
        return
    try:
        adapter.close(handle)
    except BaseException:
        # Cleanup cannot replace an already selected finite domain failure.
        pass


def _forget_handle_by_identity(handles: list[object], target: object) -> None:
    for index in range(len(handles) - 1, -1, -1):
        if handles[index] is target:
            handles.pop(index)
            return


def _split_absolute(path: str, platform_family: str) -> tuple[str, tuple[str, ...]]:
    validated = validate_absolute_skill_path(path, platform_family)
    if platform_family == LINUX_PLATFORM:
        return "/", tuple(component for component in validated.split("/") if component)
    return validated[:3], (() if len(validated) == 3 else tuple(validated[3:].split("\\")))


def _open_absolute_directory(
    adapter: SecureFilesystemAdapter,
    path: str,
    counters: _Counters,
) -> tuple[object, object | None]:
    # Native Linux can prove absolute components with path-only FDs when a
    # sandbox grants READ_DIR only at the final configured root.
    linux_path_opener = getattr(adapter, "open_absolute_directory", None)
    if adapter.platform_family == LINUX_PLATFORM and callable(linux_path_opener):
        try:
            return linux_path_opener(path), None
        except _FilesystemFailure as failure:
            raise _translate_filesystem_failure(failure, root=True) from failure.cause
    anchor_text, components = _split_absolute(path, adapter.platform_family)
    try:
        anchor = adapter.open_anchor(anchor_text)
    except _FilesystemFailure as failure:
        raise _translate_filesystem_failure(failure, root=True) from failure.cause
    current = anchor
    for component in components:
        try:
            exact = _find_exact_component(adapter, current, component, counters)
            child = adapter.open_directory(current, exact)
        except _FilesystemFailure as failure:
            if current is not anchor:
                _close_quietly(adapter, current)
            _close_quietly(adapter, anchor)
            raise _translate_filesystem_failure(failure, root=True) from failure.cause
        except BaseException:
            if current is not anchor:
                _close_quietly(adapter, current)
            _close_quietly(adapter, anchor)
            raise
        if current is not anchor:
            _close_quietly(adapter, current)
        current = child
    return current, (None if current is anchor else anchor)


def _open_relative_directory(
    adapter: SecureFilesystemAdapter,
    parent: object,
    relative_path: str,
    counters: _Counters,
) -> object:
    current = parent
    owned_current = False
    try:
        for component in relative_path.split("/"):
            exact = _find_exact_component(adapter, current, component, counters)
            child = adapter.open_directory(current, exact)
            if owned_current:
                _close_quietly(adapter, current)
            current = child
            owned_current = True
        return current
    except _FilesystemFailure as failure:
        if owned_current:
            _close_quietly(adapter, current)
        raise _translate_filesystem_failure(failure, root=True) from failure.cause
    except BaseException:
        if owned_current:
            _close_quietly(adapter, current)
        raise


def _identity(
    adapter: SecureFilesystemAdapter,
    handle: object,
    *,
    root: bool,
) -> FilesystemIdentity:
    try:
        return adapter.identity(handle)
    except _FilesystemFailure as failure:
        raise _translate_filesystem_failure(failure, root=root) from failure.cause


class SkillSourceRevalidator:
    """Private one-shot exact-manifest callback for an owned transaction."""

    __slots__ = (
        "_adapter",
        "_configuration",
        "_expected",
        "_project_root",
        "_retained_handles",
        "_lock",
        "_used",
    )

    def __init__(
        self,
        *,
        adapter: SecureFilesystemAdapter,
        configuration: SkillRegistryConfiguration,
        project_root: str,
        expected: PreparedSkillRegistry,
        retained_handles: tuple[object, ...],
    ) -> None:
        self._adapter = adapter
        self._configuration = configuration
        self._project_root = project_root
        self._expected = expected
        self._retained_handles = retained_handles
        self._lock = threading.Lock()
        self._used = False

    def __call__(self) -> None:
        with self._lock:
            if self._used:
                raise _error(
                    SkillFailureCode.INVALID_CONTRACT,
                    "skill source revalidator is one-shot",
                )
            self._used = True
            try:
                second, handles = _discover_once(
                    self._configuration,
                    self._project_root,
                    self._adapter,
                    parse_descriptors=False,
                )
                try:
                    if len(second.roots) != len(self._expected.roots) or any(
                        not _same_stable_identity(left.identity, right.identity)
                        for left, right in zip(second.roots, self._expected.roots)
                    ):
                        raise _error(
                            SkillFailureCode.ROOT_CHANGED,
                            "configured root identity changed",
                        )
                    if not _same_stable_identity(
                        second.project_root_identity,
                        self._expected.project_root_identity,
                    ):
                        raise _error(
                            SkillFailureCode.ROOT_CHANGED,
                            "operation project root identity changed",
                        )
                    second_candidate_paths = tuple(
                        (candidate.root_id, candidate.relative_path)
                        for candidate in second.manifest.candidates
                    )
                    expected_candidate_paths = tuple(
                        (candidate.root_id, candidate.relative_path)
                        for candidate in self._expected.manifest.candidates
                    )
                    if second_candidate_paths != expected_candidate_paths:
                        raise _error(
                            SkillFailureCode.DIRECTORY_CHANGED_DURING_SCAN,
                            "skill directory manifest changed during refresh",
                        )
                    if second.manifest.candidates != self._expected.manifest.candidates:
                        raise _error(
                            SkillFailureCode.SOURCE_CHANGED_DURING_READ,
                            "skill source manifest changed during refresh",
                        )
                    if second.manifest.directories != self._expected.manifest.directories:
                        raise _error(
                            SkillFailureCode.DIRECTORY_CHANGED_DURING_SCAN,
                            "skill directory manifest changed during refresh",
                        )
                finally:
                    for handle in reversed(handles):
                        _close_quietly(self._adapter, handle)
            except SkillRegistryError as exc:
                if exc.code in {
                    SkillFailureCode.ROOT_MISSING,
                    SkillFailureCode.ROOT_UNREADABLE,
                    SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                    SkillFailureCode.MOUNT_BOUNDARY_REJECTED,
                    SkillFailureCode.PATH_ALIAS_COLLISION,
                }:
                    raise _error(SkillFailureCode.ROOT_CHANGED, "configured root changed") from exc
                raise
            finally:
                for handle in reversed(self._retained_handles):
                    _close_quietly(self._adapter, handle)
                self._retained_handles = ()

    def close(self) -> None:
        """Release retained first-pass handles when persistence is abandoned."""

        with self._lock:
            if self._used:
                return
            self._used = True
            for handle in reversed(self._retained_handles):
                _close_quietly(self._adapter, handle)
            self._retained_handles = ()


@dataclass(frozen=True, slots=True)
class LoadedSkillRegistry:
    prepared_registry: PreparedSkillRegistry
    source_revalidator: SkillSourceRevalidator

    def close(self) -> None:
        self.source_revalidator.close()


def _open_roots(
    configuration: SkillRegistryConfiguration,
    project_root: str,
    adapter: SecureFilesystemAdapter,
    counters: _Counters,
) -> tuple[object, object | None, list[_OpenedRoot]]:
    project_handle, project_anchor = _open_absolute_directory(
        adapter,
        project_root,
        counters,
    )
    opened: list[_OpenedRoot] = []
    try:
        project_identity = _identity(adapter, project_handle, root=True)
        if project_identity.file_type != "directory":
            raise _error(
                SkillFailureCode.ROOT_UNREADABLE,
                "operation project root is not a directory",
            )
        physical_roots: set[tuple[str, str, str]] = set()
        for root in configuration.roots:
            if root.scope is SkillScope.REPOSITORY:
                handle = _open_relative_directory(
                    adapter,
                    project_handle,
                    root.configured_path,
                    counters,
                )
                anchor = None
            else:
                handle, anchor = _open_absolute_directory(
                    adapter,
                    root.configured_path,
                    counters,
                )
            try:
                identity = _identity(adapter, handle, root=True)
            except BaseException:
                _close_quietly(adapter, handle)
                _close_quietly(adapter, anchor)
                raise
            if identity.file_type != "directory":
                _close_quietly(adapter, handle)
                _close_quietly(adapter, anchor)
                raise _error(
                    SkillFailureCode.ROOT_UNREADABLE,
                    "configured root is not a directory",
                )
            if identity.physical_key in physical_roots:
                _close_quietly(adapter, handle)
                _close_quietly(adapter, anchor)
                raise _error(
                    SkillFailureCode.DUPLICATE_PHYSICAL_SOURCE,
                    "configured roots resolve to the same physical identity",
                )
            physical_roots.add(identity.physical_key)
            opened.append(_OpenedRoot(root, handle, identity, anchor))
        return project_handle, project_anchor, opened
    except BaseException:
        for root in reversed(opened):
            _close_quietly(adapter, root.handle)
            _close_quietly(adapter, root.anchor)
        _close_quietly(adapter, project_handle)
        _close_quietly(adapter, project_anchor)
        raise


def _verify_reopened_namespaces(
    configuration: SkillRegistryConfiguration,
    project_root: str,
    adapter: SecureFilesystemAdapter,
    counters: _Counters,
    expected_project_identity: FilesystemIdentity,
    expected_roots: list[_OpenedRoot],
) -> None:
    """Reopen every namespace path after a pass and compare stable identity."""

    try:
        project_handle, project_anchor, reopened_roots = _open_roots(
            configuration,
            project_root,
            adapter,
            counters,
        )
    except SkillRegistryError as exc:
        if exc.code in {
            SkillFailureCode.ROOT_MISSING,
            SkillFailureCode.ROOT_UNREADABLE,
            SkillFailureCode.ROOT_CHANGED,
        }:
            raise _error(
                SkillFailureCode.ROOT_CHANGED,
                "skill namespace changed during discovery",
            ) from exc
        raise
    reopened_handles: list[object] = [project_handle]
    if project_anchor is not None:
        reopened_handles.append(project_anchor)
    for root in reopened_roots:
        reopened_handles.append(root.handle)
        if root.anchor is not None:
            reopened_handles.append(root.anchor)
    try:
        reopened_project_identity = _identity(
            adapter,
            project_handle,
            root=True,
        )
        if not _same_stable_identity(
            reopened_project_identity,
            expected_project_identity,
        ):
            raise _error(
                SkillFailureCode.ROOT_CHANGED,
                "operation project root namespace changed during discovery",
            )
        if len(reopened_roots) != len(expected_roots):
            raise _error(
                SkillFailureCode.ROOT_CHANGED,
                "configured root namespace changed during discovery",
            )
        for reopened, expected in zip(reopened_roots, expected_roots):
            if (
                reopened.configuration.root_id != expected.configuration.root_id
                or not _same_stable_identity(reopened.identity, expected.identity)
            ):
                raise _error(
                    SkillFailureCode.ROOT_CHANGED,
                    "configured root namespace changed during discovery",
                )
    finally:
        for handle in reversed(reopened_handles):
            _close_quietly(adapter, handle)


def _scan_roots(
    opened: list[_OpenedRoot],
    adapter: SecureFilesystemAdapter,
    counters: _Counters,
    retained_handles: list[object],
    *,
    parse_descriptors: bool,
) -> tuple[DiscoveryManifest, tuple[PreparedSkillSource, ...]]:
    directories: list[ManifestDirectory] = []
    candidates: list[ManifestCandidate] = []
    sources: list[PreparedSkillSource] = []
    physical: set[tuple[str, str, str]] = {root.identity.physical_key for root in opened}

    for opened_root in opened:
        counters.directory()
        queue: deque[tuple[object, str, int, bool]] = deque(
            [(opened_root.handle, "", 0, False)]
        )
        while queue:
            directory_handle, directory_path, depth, owns_handle = queue.popleft()
            try:
                before = _identity(adapter, directory_handle, root=False)
                names = _enumerated_names(adapter, directory_handle, counters)
                manifest_entries: list[ManifestEntry] = []
                for name_record in names:
                    name = name_record.name
                    relative_path = (
                        name
                        if not directory_path
                        else f"{directory_path}/{name}"
                    )
                    try:
                        relative_bytes = relative_path.encode("utf-8", "strict")
                    except UnicodeEncodeError as exc:
                        raise _error(
                            SkillFailureCode.INVALID_UTF8,
                            "skill source path is not strict UTF-8",
                        ) from exc
                    if len(relative_bytes) > MAX_SKILL_SOURCE_RELATIVE_PATH_BYTES:
                        raise _error(
                            SkillFailureCode.PATH_ESCAPE,
                            "skill source path exceeds the byte limit",
                        )
                    try:
                        entry_handle = adapter.open_entry(directory_handle, name)
                    except _FilesystemFailure as failure:
                        raise _translate_filesystem_failure(
                            failure,
                            root=False,
                        ) from failure.cause
                    retained_handles.append(entry_handle)
                    queued = False
                    try:
                        entry_identity = _identity(adapter, entry_handle, root=False)
                        if entry_identity.file_type in {"link", "reparse"}:
                            raise _error(
                                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                                "link or reparse entry rejected",
                            )
                        if (
                            entry_identity.volume_identity
                            != opened_root.identity.volume_identity
                        ):
                            raise _error(
                                SkillFailureCode.MOUNT_BOUNDARY_REJECTED,
                                "configured root mount or volume boundary crossed",
                            )
                        if entry_identity.physical_key in physical:
                            raise _error(
                                SkillFailureCode.DUPLICATE_PHYSICAL_SOURCE,
                                "filesystem entries share a physical identity",
                            )
                        physical.add(entry_identity.physical_key)
                        manifest_entries.append(
                            ManifestEntry(
                                opened_root.configuration.root_id,
                                relative_path,
                                entry_identity.file_type,
                                entry_identity,
                            )
                        )
                        if entry_identity.file_type == "directory":
                            if depth >= MAX_SKILL_DISCOVERY_DEPTH:
                                raise _error(
                                    SkillFailureCode.DISCOVERY_DEPTH_EXCEEDED,
                                    "skill discovery depth limit exceeded",
                                )
                            counters.directory()
                            queue.append(
                                (entry_handle, relative_path, depth + 1, True)
                            )
                            queued = True
                        elif entry_identity.file_type == "regular":
                            if name == "SKILL.md":
                                counters.file()
                                if entry_identity.link_count != 1:
                                    raise _error(
                                        SkillFailureCode.DUPLICATE_PHYSICAL_SOURCE,
                                        "skill source has a non-unique link count",
                                    )
                                try:
                                    raw = adapter.read_file(
                                        entry_handle,
                                        MAX_SKILL_SOURCE_BYTES + 1,
                                    )
                                except _FilesystemFailure as failure:
                                    raise _translate_filesystem_failure(
                                        failure,
                                        root=False,
                                    ) from failure.cause
                                if len(raw) > MAX_SKILL_SOURCE_BYTES:
                                    raise _error(
                                        SkillFailureCode.SOURCE_TOO_LARGE,
                                        "skill source exceeds the byte limit",
                                    )
                                after_read = _identity(
                                    adapter,
                                    entry_handle,
                                    root=False,
                                )
                                if (
                                    after_read != entry_identity
                                    or after_read.size != len(raw)
                                ):
                                    raise _error(
                                        SkillFailureCode.SOURCE_CHANGED_DURING_READ,
                                        "skill source changed during read",
                                    )
                                normalized_bytes = raw.replace(
                                    b"\r\n",
                                    b"\n",
                                ).replace(b"\r", b"\n")
                                digest = hashlib.sha256(normalized_bytes).hexdigest()
                                candidates.append(
                                    ManifestCandidate(
                                        opened_root.configuration.root_id,
                                        relative_path,
                                        after_read,
                                        len(raw),
                                        digest,
                                    )
                                )
                                if parse_descriptors:
                                    descriptor = parse_skill_source(
                                        raw,
                                        scope=opened_root.configuration.scope,
                                        source_relative_path=relative_path,
                                    )
                                    if descriptor.source_content_sha256 != digest:
                                        raise _error(
                                            SkillFailureCode.SOURCE_CHANGED_DURING_READ,
                                            "skill source digest changed during parsing",
                                        )
                                    sources.append(
                                        PreparedSkillSource(
                                            opened_root.configuration.root_id,
                                            opened_root.configuration.configured_root_sha256,
                                            descriptor,
                                        )
                                    )
                        else:
                            raise _error(
                                SkillFailureCode.SOURCE_UNREADABLE,
                                "special filesystem entry rejected",
                            )
                    finally:
                        if not queued:
                            _forget_handle_by_identity(
                                retained_handles,
                                entry_handle,
                            )
                            _close_quietly(adapter, entry_handle)
                after = _identity(adapter, directory_handle, root=False)
                if after != before:
                    raise _error(
                        SkillFailureCode.DIRECTORY_CHANGED_DURING_SCAN,
                        "skill directory changed during enumeration",
                    )
                directories.append(
                    ManifestDirectory(
                        opened_root.configuration.root_id,
                        directory_path,
                        depth,
                        after,
                        tuple(manifest_entries),
                    )
                )
            finally:
                if owns_handle:
                    _forget_handle_by_identity(
                        retained_handles,
                        directory_handle,
                    )
                    _close_quietly(adapter, directory_handle)
        if not _same_stable_identity(
            _identity(adapter, opened_root.handle, root=True),
            opened_root.identity,
        ):
            raise _error(SkillFailureCode.ROOT_CHANGED, "configured root changed during scan")
    exact_versions: dict[tuple[object, ...], PreparedSkillSource] = {}
    snapshot_ids: set[str] = set()
    for source in sources:
        descriptor = source.descriptor
        version_identity = (
            descriptor.scope,
            descriptor.source_relative_path,
            descriptor.name,
            descriptor.version,
        )
        previous = exact_versions.get(version_identity)
        if previous is not None:
            previous_descriptor = previous.descriptor
            if (
                previous_descriptor.snapshot_id == descriptor.snapshot_id
                and previous_descriptor.source_content_sha256
                == descriptor.source_content_sha256
            ):
                code = SkillFailureCode.DUPLICATE_IDENTITY
                message = "skill discovery repeats an exact immutable identity"
            else:
                code = SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT
                message = "skill discovery has different content for one exact version"
            raise _error(code, message)
        exact_versions[version_identity] = source
        if descriptor.snapshot_id in snapshot_ids:
            raise _error(
                SkillFailureCode.DUPLICATE_IDENTITY,
                "skill discovery repeats a snapshot identity",
            )
        snapshot_ids.add(descriptor.snapshot_id)

    def total_order(source: PreparedSkillSource) -> tuple[object, ...]:
        descriptor = source.descriptor
        precedence, exact_version = skill_semver_sort_key(descriptor.version)
        return (
            0 if descriptor.scope is SkillScope.REPOSITORY else 1,
            descriptor.source_relative_path.encode("utf-8"),
            descriptor.name.encode("utf-8"),
            precedence,
            exact_version,
            descriptor.snapshot_id.encode("ascii"),
        )

    ordered_sources = tuple(sorted(sources, key=total_order))
    return DiscoveryManifest(tuple(directories), tuple(candidates)), ordered_sources


def _discover_once(
    configuration: SkillRegistryConfiguration,
    project_root: str,
    adapter: SecureFilesystemAdapter,
    *,
    parse_descriptors: bool,
) -> tuple[PreparedSkillRegistry, tuple[object, ...]]:
    counters = _Counters()
    project_handle, project_anchor, opened = _open_roots(
        configuration,
        project_root,
        adapter,
        counters,
    )
    handles: list[object] = [project_handle]
    if project_anchor is not None:
        handles.append(project_anchor)
    for root in opened:
        handles.append(root.handle)
        if root.anchor is not None:
            handles.append(root.anchor)
    try:
        project_identity = _identity(adapter, project_handle, root=True)
        manifest, sources = _scan_roots(
            opened,
            adapter,
            counters,
            handles,
            parse_descriptors=parse_descriptors,
        )
        _verify_reopened_namespaces(
            configuration,
            project_root,
            adapter,
            _Counters(),
            project_identity,
            opened,
        )
        prepared_roots = tuple(
            PreparedSkillRoot(
                root.configuration.root_id,
                root.configuration.configured_root_sha256,
                root.configuration.scope,
                root.identity,
            )
            for root in opened
        )
        return (
            PreparedSkillRegistry(
                configuration.configuration_sha256,
                project_identity,
                prepared_roots,
                sources,
                manifest,
            ),
            tuple(handles),
        )
    except BaseException:
        for handle in reversed(handles):
            _close_quietly(adapter, handle)
        raise


def create_native_filesystem_adapter() -> SecureFilesystemAdapter:
    """Construct the strict adapter for the current supported host."""

    platform_family = native_skill_platform_family()
    if platform_family == LINUX_PLATFORM:
        from ._linux_fs import LinuxSecureFilesystemAdapter

        return LinuxSecureFilesystemAdapter()
    if platform_family == WINDOWS_PLATFORM:
        from ._windows_fs import WindowsSecureFilesystemAdapter

        return WindowsSecureFilesystemAdapter()
    raise _error(
        SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
        "secure filesystem adapter is unavailable",
    )


class SkillLoader:
    """Construction-scoped deterministic skill source loader."""

    __slots__ = ("_adapter", "_configuration")

    def __init__(
        self,
        configuration: SkillRegistryConfiguration,
        adapter: SecureFilesystemAdapter | None = None,
    ) -> None:
        if not isinstance(configuration, SkillRegistryConfiguration):
            raise _error(
                SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                "loader configuration is invalid",
            )
        self._configuration = configuration
        self._adapter = adapter if adapter is not None else create_native_filesystem_adapter()
        required_members = (
            "platform_family",
            "probe",
            "open_anchor",
            "enumerate_directory",
            "open_directory",
            "open_entry",
            "identity",
            "read_file",
            "close",
        )
        if any(not hasattr(self._adapter, member) for member in required_members):
            raise _error(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "secure filesystem adapter is invalid",
            )
        if self._adapter.platform_family not in SUPPORTED_SKILL_PLATFORM_FAMILIES:
            raise _error(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "secure filesystem adapter platform is unsupported",
            )

    def load(self, project_root: object) -> LoadedSkillRegistry:
        """Run the first complete pass and retain a one-shot second pass."""

        if not isinstance(project_root, str):
            raise _error(SkillFailureCode.INVALID_CONTRACT, "operation project root is invalid")
        validate_absolute_skill_path(project_root, self._adapter.platform_family)
        try:
            self._adapter.probe()
        except _FilesystemFailure as failure:
            raise _translate_filesystem_failure(failure, root=False) from failure.cause
        prepared, handles = _discover_once(
            self._configuration,
            project_root,
            self._adapter,
            parse_descriptors=True,
        )
        callback = SkillSourceRevalidator(
            adapter=self._adapter,
            configuration=self._configuration,
            project_root=project_root,
            expected=prepared,
            retained_handles=handles,
        )
        return LoadedSkillRegistry(prepared, callback)


def load_skill_registry(
    configuration: SkillRegistryConfiguration,
    project_root: str,
    *,
    adapter: SecureFilesystemAdapter | None = None,
) -> LoadedSkillRegistry:
    """Convenience entry point used by the Registry construction boundary."""

    return SkillLoader(configuration, adapter).load(project_root)


__all__ = [
    "DiscoveryManifest",
    "FilesystemDirectoryName",
    "FilesystemIdentity",
    "LoadedSkillRegistry",
    "ManifestCandidate",
    "ManifestDirectory",
    "ManifestEntry",
    "PreparedSkillRegistry",
    "PreparedSkillRoot",
    "PreparedSkillSource",
    "SecureFilesystemAdapter",
    "SkillLoader",
    "SkillSourceRevalidator",
    "canonical_skill_metadata_json",
    "create_native_filesystem_adapter",
    "load_skill_registry",
    "parse_skill_source",
]
