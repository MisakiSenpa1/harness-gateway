"""Linux handle-relative/no-follow filesystem capability for V2.2 skills."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
import unicodedata
from collections.abc import Iterator

from harness_gateway.core.contracts import SkillFailureCode

from .loader import (
    FilesystemDirectoryName,
    FilesystemIdentity,
    _FilesystemFailure,
)


_AT_SYMLINK_NOFOLLOW = 0x100
_AT_EMPTY_PATH = 0x1000
_STATX_BASIC_STATS = 0x07FF
_STATX_MNT_ID = 0x1000


class _StatxTimestamp(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_uint32),
        ("__reserved", ctypes.c_int32),
    ]


class _Statx(ctypes.Structure):
    _fields_ = [
        ("stx_mask", ctypes.c_uint32),
        ("stx_blksize", ctypes.c_uint32),
        ("stx_attributes", ctypes.c_uint64),
        ("stx_nlink", ctypes.c_uint32),
        ("stx_uid", ctypes.c_uint32),
        ("stx_gid", ctypes.c_uint32),
        ("stx_mode", ctypes.c_uint16),
        ("__spare0", ctypes.c_uint16),
        ("stx_ino", ctypes.c_uint64),
        ("stx_size", ctypes.c_uint64),
        ("stx_blocks", ctypes.c_uint64),
        ("stx_attributes_mask", ctypes.c_uint64),
        ("stx_atime", _StatxTimestamp),
        ("stx_btime", _StatxTimestamp),
        ("stx_ctime", _StatxTimestamp),
        ("stx_mtime", _StatxTimestamp),
        ("stx_rdev_major", ctypes.c_uint32),
        ("stx_rdev_minor", ctypes.c_uint32),
        ("stx_dev_major", ctypes.c_uint32),
        ("stx_dev_minor", ctypes.c_uint32),
        ("stx_mnt_id", ctypes.c_uint64),
        ("stx_dio_mem_align", ctypes.c_uint32),
        ("stx_dio_offset_align", ctypes.c_uint32),
        ("__spare3", ctypes.c_uint64 * 12),
    ]


def _failure_from_os(exc: OSError, message: str) -> _FilesystemFailure:
    if exc.errno == errno.ENOENT:
        code = SkillFailureCode.SOURCE_MISSING
    elif exc.errno in {errno.ELOOP, getattr(errno, "EMLINK", -1)}:
        code = SkillFailureCode.LINK_OR_REPARSE_REJECTED
    elif exc.errno in {errno.EXDEV, getattr(errno, "ESTALE", -1)}:
        code = SkillFailureCode.MOUNT_BOUNDARY_REJECTED
    else:
        code = SkillFailureCode.SOURCE_UNREADABLE
    return _FilesystemFailure(code, message, exc)


class LinuxSecureFilesystemAdapter:
    """Strict Linux adapter using directory FDs and ``statx`` mount IDs."""

    platform_family = "linux"

    def __init__(self) -> None:
        self._libc: ctypes.CDLL | None = None
        self._statx: object | None = None

    @staticmethod
    def _directory_flags() -> int:
        required = ("O_CLOEXEC", "O_NOFOLLOW", "O_DIRECTORY")
        if any(not hasattr(os, name) for name in required):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "required Linux no-follow flags are unavailable",
            )
        return os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY

    @staticmethod
    def _path_flags() -> int:
        required = ("O_PATH", "O_CLOEXEC", "O_NOFOLLOW", "O_DIRECTORY")
        if any(not hasattr(os, name) for name in required):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "required Linux path-only flags are unavailable",
            )
        return os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY

    @staticmethod
    def _file_flags() -> int:
        required = ("O_CLOEXEC", "O_NOFOLLOW")
        if any(not hasattr(os, name) for name in required):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "required Linux no-follow flags are unavailable",
            )
        return os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)

    def _load_statx(self) -> object:
        if self._statx is not None:
            return self._statx
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            function = libc.statx
            function.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_uint,
                ctypes.POINTER(_Statx),
            ]
            function.restype = ctypes.c_int
        except (AttributeError, OSError) as exc:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux statx mount identity is unavailable",
                exc,
            ) from exc
        self._libc = libc
        self._statx = function
        return function

    def _mount_id(self, fd: int) -> int:
        function = self._load_statx()
        result = _Statx()
        ctypes.set_errno(0)
        status = function(  # type: ignore[operator]
            fd,
            b"",
            _AT_EMPTY_PATH | _AT_SYMLINK_NOFOLLOW,
            _STATX_BASIC_STATS | _STATX_MNT_ID,
            ctypes.byref(result),
        )
        if status != 0:
            number = ctypes.get_errno()
            exc = OSError(number, os.strerror(number))
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux statx mount identity probe failed",
                exc,
            ) from exc
        if result.stx_mask & _STATX_MNT_ID == 0:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux statx did not report a mount identity",
            )
        return int(result.stx_mnt_id)

    def probe(self) -> None:
        if not sys.platform.startswith("linux"):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux secure filesystem capability is unavailable",
            )
        path_flags = self._path_flags()
        self._directory_flags()
        self._file_flags()
        if os.open not in os.supports_dir_fd:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux directory-FD child opens are unavailable",
            )
        handle: int | None = None
        try:
            handle = os.open("/", path_flags)
            self._mount_id(handle)
            os.fstat(handle)
            if self._fd_path(handle) != "/":
                raise _FilesystemFailure(
                    SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                    "Linux path-only anchor identity is ambiguous",
                )
        except _FilesystemFailure:
            raise
        except (OSError, TypeError) as exc:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux path-only directory-FD probe failed",
                exc,
            ) from exc
        finally:
            if handle is not None:
                try:
                    os.close(handle)
                except OSError:
                    pass

    def open_anchor(self, anchor: str) -> object:
        if anchor != "/":
            raise _FilesystemFailure(
                SkillFailureCode.PATH_ESCAPE,
                "Linux secure traversal anchor is invalid",
            )
        try:
            return os.open("/", self._path_flags())
        except OSError as exc:
            raise _failure_from_os(exc, "Linux filesystem anchor is unreadable") from exc

    @staticmethod
    def _fd_path(handle: int) -> str:
        try:
            value = os.readlink(f"/proc/self/fd/{handle}")
        except (OSError, TypeError) as exc:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux path-only handle spelling is unavailable",
                exc,
            ) from exc
        if not isinstance(value, str) or not value.startswith("/"):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Linux path-only handle spelling is ambiguous",
            )
        return value

    @staticmethod
    def _verify_path_spelling(actual: str, expected: str) -> None:
        if actual == expected:
            return
        actual_key = unicodedata.normalize("NFC", actual).casefold()
        expected_key = unicodedata.normalize("NFC", expected).casefold()
        if actual_key == expected_key:
            raise _FilesystemFailure(
                SkillFailureCode.PATH_ALIAS_COLLISION,
                "Linux absolute path component uses a filesystem alias",
            )
        raise _FilesystemFailure(
            SkillFailureCode.ROOT_CHANGED,
            "Linux absolute path changed during component traversal",
        )

    def open_absolute_directory(self, path: str) -> object:
        """Open one absolute root without requiring READ_DIR on its ancestors."""

        if path != "/" and (
            not path.startswith("/")
            or path.endswith("/")
            or "//" in path
            or any(component in {"", ".", ".."} for component in path[1:].split("/"))
        ):
            raise _FilesystemFailure(
                SkillFailureCode.PATH_ESCAPE,
                "Linux absolute directory path is invalid",
            )
        components = () if path == "/" else tuple(path[1:].split("/"))
        current: int | None = None
        try:
            current = os.open("/", self._path_flags())
            expected_path = ""
            for component in components:
                before = self._lstat(current, component)
                if not stat.S_ISDIR(before.st_mode):
                    raise _FilesystemFailure(
                        SkillFailureCode.SOURCE_UNREADABLE,
                        "Linux absolute path component is not a directory",
                    )
                child: int | None = None
                try:
                    child = os.open(
                        component,
                        self._path_flags(),
                        dir_fd=current,
                    )
                    after = os.fstat(child)
                    if not self._same_object(before, after):
                        raise _FilesystemFailure(
                            SkillFailureCode.ROOT_CHANGED,
                            "Linux absolute path identity changed during open",
                        )
                    expected_path = f"{expected_path}/{component}"
                    self._verify_path_spelling(
                        self._fd_path(child),
                        expected_path,
                    )
                except BaseException:
                    if child is not None:
                        try:
                            os.close(child)
                        except OSError:
                            pass
                    raise
                try:
                    os.close(current)
                except OSError:
                    pass
                current = child

            before_readable = os.fstat(current)
            readable: int | None = None
            try:
                readable = os.open(
                    ".",
                    self._directory_flags(),
                    dir_fd=current,
                )
                after_readable = os.fstat(readable)
                if not self._same_object(before_readable, after_readable):
                    raise _FilesystemFailure(
                        SkillFailureCode.ROOT_CHANGED,
                        "Linux absolute directory changed during readable open",
                    )
                return readable
            except BaseException:
                if readable is not None:
                    try:
                        os.close(readable)
                    except OSError:
                        pass
                raise
        except _FilesystemFailure:
            raise
        except OSError as exc:
            raise _failure_from_os(
                exc,
                "Linux absolute directory component open failed",
            ) from exc
        finally:
            if current is not None:
                try:
                    os.close(current)
                except OSError:
                    pass

    def enumerate_directory(self, handle: object) -> Iterator[FilesystemDirectoryName]:
        if not isinstance(handle, int):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux directory handle is invalid",
            )

        def generate() -> Iterator[FilesystemDirectoryName]:
            try:
                with os.scandir(handle) as iterator:
                    for entry in iterator:
                        yield FilesystemDirectoryName(entry.name)
            except TypeError as exc:
                raise _FilesystemFailure(
                    SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                    "Linux directory-FD enumeration is unavailable",
                    exc,
                ) from exc
            except OSError as exc:
                raise _failure_from_os(exc, "Linux directory enumeration failed") from exc

        return generate()

    @staticmethod
    def _lstat(parent: int, name: str) -> os.stat_result:
        try:
            result = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except OSError as exc:
            raise _failure_from_os(exc, "Linux child metadata read failed") from exc
        if stat.S_ISLNK(result.st_mode):
            raise _FilesystemFailure(
                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                "Linux symbolic link rejected",
            )
        return result

    @staticmethod
    def _same_object(before: os.stat_result, after: os.stat_result) -> bool:
        return (
            before.st_dev == after.st_dev
            and before.st_ino == after.st_ino
            and stat.S_IFMT(before.st_mode) == stat.S_IFMT(after.st_mode)
        )

    def open_directory(self, parent: object, name: str) -> object:
        if not isinstance(parent, int):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux parent directory handle is invalid",
            )
        before = self._lstat(parent, name)
        if not stat.S_ISDIR(before.st_mode):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux path component is not a directory",
            )
        handle: int | None = None
        try:
            handle = os.open(name, self._directory_flags(), dir_fd=parent)
            after = os.fstat(handle)
        except OSError as exc:
            if handle is not None:
                try:
                    os.close(handle)
                except OSError:
                    pass
            raise _failure_from_os(exc, "Linux directory child open failed") from exc
        if not self._same_object(before, after):
            os.close(handle)
            raise _FilesystemFailure(
                SkillFailureCode.ROOT_CHANGED,
                "Linux directory identity changed during open",
            )
        return handle

    def open_entry(self, parent: object, name: str) -> object:
        if not isinstance(parent, int):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux parent directory handle is invalid",
            )
        before = self._lstat(parent, name)
        if stat.S_ISDIR(before.st_mode):
            return self.open_directory(parent, name)
        if not stat.S_ISREG(before.st_mode):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux special filesystem entry rejected",
            )
        handle: int | None = None
        try:
            handle = os.open(name, self._file_flags(), dir_fd=parent)
            after = os.fstat(handle)
        except OSError as exc:
            if handle is not None:
                try:
                    os.close(handle)
                except OSError:
                    pass
            raise _failure_from_os(exc, "Linux source child open failed") from exc
        if not self._same_object(before, after) or not stat.S_ISREG(after.st_mode):
            os.close(handle)
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_CHANGED_DURING_READ,
                "Linux source identity changed during open",
            )
        return handle

    def identity(self, handle: object) -> FilesystemIdentity:
        if not isinstance(handle, int):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux filesystem handle is invalid",
            )
        try:
            result = os.fstat(handle)
        except OSError as exc:
            raise _failure_from_os(exc, "Linux handle identity read failed") from exc
        mode = result.st_mode
        if stat.S_ISDIR(mode):
            file_type = "directory"
        elif stat.S_ISREG(mode):
            file_type = "regular"
        elif stat.S_ISLNK(mode):
            file_type = "link"
        else:
            file_type = "special"
        mount_id = self._mount_id(handle)
        return FilesystemIdentity(
            platform_family=self.platform_family,
            volume_identity=f"mnt:{mount_id:x}",
            file_identity=f"{int(result.st_dev):x}:{int(result.st_ino):x}",
            file_type=file_type,
            link_count=int(result.st_nlink),
            size=int(result.st_size),
            modified_ns=int(result.st_mtime_ns),
            changed_ns=int(result.st_ctime_ns),
        )

    def read_file(self, handle: object, maximum_bytes: int) -> bytes:
        if not isinstance(handle, int) or maximum_bytes < 1:
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Linux source read request is invalid",
            )
        chunks: list[bytes] = []
        remaining = maximum_bytes
        try:
            os.lseek(handle, 0, os.SEEK_SET)
            while remaining:
                chunk = os.read(handle, min(remaining, 64 * 1024))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
        except OSError as exc:
            raise _failure_from_os(exc, "Linux source read failed") from exc
        return b"".join(chunks)

    def close(self, handle: object) -> None:
        if isinstance(handle, int):
            try:
                os.close(handle)
            except OSError:
                pass


__all__ = ["LinuxSecureFilesystemAdapter"]
