"""Trusted, construction-only configuration for the V2.2 Skill Registry.

This module validates path text; it never repairs, resolves, expands, or opens
paths.  The secure loader separately proves that every accepted component has
the exact spelling and identity reported by the host filesystem.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import unicodedata
from dataclasses import InitVar, dataclass, field

from harness_gateway.core.contracts import (
    MAX_MEMORY_PROJECT_ROOT_BYTES,
    MAX_SKILL_CONFIGURED_ROOTS,
    MAX_SKILL_ROOT_ID_BYTES,
    SkillFailureCode,
    SkillRegistryError,
    SkillScope,
)


LINUX_PLATFORM = "linux"
WINDOWS_PLATFORM = "windows"
SUPPORTED_SKILL_PLATFORM_FAMILIES = (LINUX_PLATFORM, WINDOWS_PLATFORM)

MAX_SKILL_ROOTS = MAX_SKILL_CONFIGURED_ROOTS
MAX_SKILL_CONFIGURED_PATH_BYTES = MAX_MEMORY_PROJECT_ROOT_BYTES

_ROOT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_WINDOWS_DRIVE_PATTERN = re.compile(r"^[A-Z]:\\")
_WINDOWS_FORBIDDEN_COMPONENT_CHARACTERS = frozenset('<>:"/\\|?*')
_WINDOWS_DOS_DEVICE_PATTERN = re.compile(
    r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)",
    re.IGNORECASE,
)


def _skill_error(code: SkillFailureCode, message: str) -> SkillRegistryError:
    """Construct one bounded failure without retaining caller path text."""

    return SkillRegistryError(code, message)


def native_skill_platform_family() -> str:
    """Return the host family understood by the secure V2.2 adapters."""

    if sys.platform.startswith("linux"):
        return LINUX_PLATFORM
    if sys.platform == "win32":
        return WINDOWS_PLATFORM
    raise _skill_error(
        SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
        "secure filesystem primitives are unavailable on this platform",
    )


def validate_skill_platform_family(value: object) -> str:
    """Validate an internal, trusted platform-family selector."""

    if value not in SUPPORTED_SKILL_PLATFORM_FAMILIES:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "invalid configured-root platform family",
        )
    return str(value)


def _encode_bounded_path(value: object) -> tuple[str, bytes]:
    if not isinstance(value, str):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured path must be canonical text",
        )
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured path must be canonical UTF-8 text",
        ) from exc
    if not encoded or len(encoded) > MAX_SKILL_CONFIGURED_PATH_BYTES:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured path is outside the byte limit",
        )
    if value != unicodedata.normalize("NFC", value):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured path must already be NFC",
        )
    if any(
        codepoint == 0xFEFF
        or 0xD800 <= codepoint <= 0xDFFF
        or 0x00 <= codepoint <= 0x1F
        or 0x7F <= codepoint <= 0x9F
        for codepoint in map(ord, value)
    ):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured path contains a forbidden code point",
        )
    return value, encoded


def validate_repository_skill_path(value: object) -> str:
    """Validate exact NFC POSIX text relative to an operation project root."""

    path, _ = _encode_bounded_path(value)
    if (
        path == "."
        or path.startswith("/")
        or path.endswith("/")
        or "//" in path
        or "\\" in path
        or (len(path) >= 2 and path[0].isascii() and path[0].isalpha() and path[1] == ":")
    ):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "repository configured path is not canonical relative POSIX text",
        )
    components = path.split("/")
    if any(component in ("", ".", "..") for component in components):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "repository configured path contains an invalid component",
        )
    return path


def validate_linux_absolute_skill_path(value: object) -> str:
    """Validate the unique Linux absolute-path byte representation."""

    path, _ = _encode_bounded_path(value)
    if not path.startswith("/") or "\\" in path:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "Linux configured path must be canonical absolute POSIX text",
        )
    if path != "/" and (path.endswith("/") or "//" in path):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "Linux configured path has a noncanonical separator",
        )
    if path != "/" and any(
        component in ("", ".", "..") for component in path[1:].split("/")
    ):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "Linux configured path contains an invalid component",
        )
    return path


def validate_windows_absolute_skill_path(value: object) -> str:
    """Validate the unique native-backslash Windows drive-path representation."""

    path, _ = _encode_bounded_path(value)
    if not _WINDOWS_DRIVE_PATTERN.match(path):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "Windows configured path must use an uppercase local drive root",
        )
    if "/" in path or (len(path) > 3 and path.endswith("\\")) or "\\\\" in path[3:]:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "Windows configured path has a noncanonical separator",
        )
    if ":" in path[2:]:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "Windows configured path contains an alternate data stream",
        )
    if len(path) == 3:
        return path
    components = path[3:].split("\\")
    for component in components:
        if (
            component in ("", ".", "..")
            or component.endswith((" ", "."))
            or any(character in _WINDOWS_FORBIDDEN_COMPONENT_CHARACTERS for character in component)
            or _WINDOWS_DOS_DEVICE_PATTERN.match(component) is not None
        ):
            raise _skill_error(
                SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                "Windows configured path contains an invalid component",
            )
    return path


def validate_absolute_skill_path(value: object, platform_family: object) -> str:
    """Validate an administrator or operation root for an explicit platform."""

    platform = validate_skill_platform_family(platform_family)
    if platform == LINUX_PLATFORM:
        return validate_linux_absolute_skill_path(value)
    return validate_windows_absolute_skill_path(value)


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured-root identity is not canonical UTF-8",
        ) from exc


def configured_root_sha256(root: "SkillRootConfiguration") -> str:
    """Return the candidate non-plaintext root fingerprint."""

    if not isinstance(root, SkillRootConfiguration):
        raise _skill_error(
            SkillFailureCode.INVALID_ROOT_CONFIGURATION,
            "configured root must be a SkillRootConfiguration",
        )
    return hashlib.sha256(
        _canonical_json(
            {
                "configured_path": root.configured_path,
                "configured_root_id": root.root_id,
                "schema_version": 1,
                "scope": root.scope.value,
            }
        )
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class SkillRootConfiguration:
    """One trusted logical configured root with validated path bytes."""

    root_id: str
    scope: SkillScope
    configured_path: str = field(repr=False)
    platform_family: InitVar[str | None] = None

    def __post_init__(self, platform_family: str | None) -> None:
        if (
            not isinstance(self.root_id, str)
            or len(self.root_id.encode("ascii", "ignore")) != len(self.root_id)
            or not 1 <= len(self.root_id) <= MAX_SKILL_ROOT_ID_BYTES
            or _ROOT_ID_PATTERN.fullmatch(self.root_id) is None
        ):
            raise _skill_error(
                SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                "configured root ID is invalid",
            )
        if not isinstance(self.scope, SkillScope):
            raise _skill_error(
                SkillFailureCode.INVALID_SCOPE,
                "configured root scope is invalid",
            )
        platform = (
            native_skill_platform_family()
            if platform_family is None
            else validate_skill_platform_family(platform_family)
        )
        if self.scope is SkillScope.REPOSITORY:
            validated = validate_repository_skill_path(self.configured_path)
        else:
            validated = validate_absolute_skill_path(self.configured_path, platform)
        object.__setattr__(self, "configured_path", validated)

    @property
    def configured_root_sha256(self) -> str:
        """Return the lexical candidate digest; enumeration must still admit it."""

        return configured_root_sha256(self)


@dataclass(frozen=True, slots=True)
class SkillRegistryConfiguration:
    """Canonical ordered tuple of all explicitly configured skill roots."""

    roots: tuple[SkillRootConfiguration, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.roots, tuple) or not 1 <= len(self.roots) <= MAX_SKILL_ROOTS:
            code = (
                SkillFailureCode.ROOT_LIMIT_EXCEEDED
                if isinstance(self.roots, tuple) and len(self.roots) > MAX_SKILL_ROOTS
                else SkillFailureCode.INVALID_ROOT_CONFIGURATION
            )
            raise _skill_error(code, "configured roots are outside the accepted bound")
        if not all(isinstance(root, SkillRootConfiguration) for root in self.roots):
            raise _skill_error(
                SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                "configured roots must be immutable root values",
            )
        if len({root.root_id for root in self.roots}) != len(self.roots):
            raise _skill_error(
                SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                "configured root IDs must be unique",
            )
        canonical = tuple(
            sorted(
                self.roots,
                key=lambda root: (
                    0 if root.scope is SkillScope.REPOSITORY else 1,
                    root.root_id.encode("utf-8"),
                ),
            )
        )
        if self.roots != canonical:
            raise _skill_error(
                SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                "configured roots are not in canonical order",
            )

    @property
    def configuration_sha256(self) -> str:
        """Return the digest of the ordered non-plaintext root manifest."""

        return hashlib.sha256(
            _canonical_json(
                {
                    "roots": [
                        {
                            "configured_root_id": root.root_id,
                            "configured_root_sha256": root.configured_root_sha256,
                            "scope": root.scope.value,
                        }
                        for root in self.roots
                    ],
                    "schema_version": 1,
                }
            )
        ).hexdigest()


__all__ = [
    "LINUX_PLATFORM",
    "MAX_SKILL_CONFIGURED_PATH_BYTES",
    "MAX_SKILL_ROOTS",
    "MAX_SKILL_ROOT_ID_BYTES",
    "SUPPORTED_SKILL_PLATFORM_FAMILIES",
    "SkillRegistryConfiguration",
    "SkillRootConfiguration",
    "WINDOWS_PLATFORM",
    "configured_root_sha256",
    "native_skill_platform_family",
    "validate_absolute_skill_path",
    "validate_linux_absolute_skill_path",
    "validate_repository_skill_path",
    "validate_skill_platform_family",
    "validate_windows_absolute_skill_path",
]
