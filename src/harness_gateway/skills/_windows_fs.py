"""Windows parent-handle-relative filesystem capability for V2.2 skills."""

from __future__ import annotations

import ctypes
import re
import sys
from collections.abc import Iterator
from ctypes import wintypes

from harness_gateway.core.contracts import SkillFailureCode

from .loader import (
    FilesystemDirectoryName,
    FilesystemIdentity,
    _FilesystemFailure,
)


_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_GENERIC_READ = 0x80000000
_FILE_LIST_DIRECTORY = 0x0001
_FILE_READ_DATA = 0x0001
_FILE_READ_ATTRIBUTES = 0x0080
_SYNCHRONIZE = 0x00100000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_OPEN = 1
_FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
_FILE_DIRECTORY_FILE = 0x00000001
_FILE_NON_DIRECTORY_FILE = 0x00000040
_FILE_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

_FILE_BASIC_INFO_CLASS = 0
_FILE_STANDARD_INFO_CLASS = 1
_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
_FILE_ID_INFO_CLASS = 18
_FILE_ID_BOTH_DIRECTORY_INFORMATION = 37

_DRIVE_UNKNOWN = 0
_DRIVE_NO_ROOT_DIR = 1
_DRIVE_REMOTE = 4
_LOCAL_DRIVE_TYPES = frozenset({2, 3, 5, 6})

_STATUS_SUCCESS = 0x00000000
_STATUS_NO_MORE_FILES = 0x80000006
_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
_STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
_STATUS_NO_SUCH_FILE = 0xC000000F
_STATUS_ACCESS_DENIED = 0xC0000022
_STATUS_NOT_A_DIRECTORY = 0xC0000103
_STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
_STATUS_REPARSE_POINT_ENCOUNTERED = 0xC000050B

_DRIVE_ROOT = re.compile(r"^[A-Z]:\\$")


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(_UnicodeString)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", wintypes.LPVOID),
        ("SecurityQualityOfService", wintypes.LPVOID),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [
        ("Status", ctypes.c_void_p),
        ("Information", ctypes.c_size_t),
    ]


class _FileId128(ctypes.Structure):
    _fields_ = [("Identifier", ctypes.c_ubyte * 16)]


class _FileIdInfo(ctypes.Structure):
    _fields_ = [
        ("VolumeSerialNumber", ctypes.c_ulonglong),
        ("FileId", _FileId128),
    ]


class _FileAttributeTagInfo(ctypes.Structure):
    _fields_ = [
        ("FileAttributes", wintypes.DWORD),
        ("ReparseTag", wintypes.DWORD),
    ]


class _FileStandardInfo(ctypes.Structure):
    _fields_ = [
        ("AllocationSize", ctypes.c_longlong),
        ("EndOfFile", ctypes.c_longlong),
        ("NumberOfLinks", wintypes.DWORD),
        ("DeletePending", wintypes.BOOLEAN),
        ("Directory", wintypes.BOOLEAN),
    ]


class _FileBasicInfo(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("FileAttributes", wintypes.DWORD),
    ]


def _unsigned_status(value: int) -> int:
    return value & 0xFFFFFFFF


def _nt_failure(status: int, message: str) -> _FilesystemFailure:
    value = _unsigned_status(status)
    if value in {
        _STATUS_OBJECT_NAME_NOT_FOUND,
        _STATUS_OBJECT_PATH_NOT_FOUND,
        _STATUS_NO_SUCH_FILE,
    }:
        code = SkillFailureCode.SOURCE_MISSING
    elif value == _STATUS_REPARSE_POINT_ENCOUNTERED:
        code = SkillFailureCode.LINK_OR_REPARSE_REJECTED
    else:
        code = SkillFailureCode.SOURCE_UNREADABLE
    return _FilesystemFailure(code, message)


class WindowsSecureFilesystemAdapter:
    """Strict Windows adapter using ``NtCreateFile`` ``RootDirectory`` opens."""

    platform_family = "windows"

    def __init__(self) -> None:
        self._kernel32: object | None = None
        self._ntdll: object | None = None
        self._functions_loaded = False

    def _load_functions(self) -> None:
        if self._functions_loaded:
            return
        if sys.platform != "win32" or not hasattr(ctypes, "WinDLL"):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows secure filesystem capability is unavailable",
            )
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ntdll = ctypes.WinDLL("ntdll")

            kernel32.CreateFileW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.LPVOID,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ]
            kernel32.CreateFileW.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.GetFileInformationByHandleEx.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                wintypes.LPVOID,
                wintypes.DWORD,
            ]
            kernel32.GetFileInformationByHandleEx.restype = wintypes.BOOL
            kernel32.ReadFile.argtypes = [
                wintypes.HANDLE,
                wintypes.LPVOID,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                wintypes.LPVOID,
            ]
            kernel32.ReadFile.restype = wintypes.BOOL
            kernel32.SetFilePointerEx.argtypes = [
                wintypes.HANDLE,
                ctypes.c_longlong,
                ctypes.POINTER(ctypes.c_longlong),
                wintypes.DWORD,
            ]
            kernel32.SetFilePointerEx.restype = wintypes.BOOL
            kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetDriveTypeW.restype = wintypes.UINT
            kernel32.QueryDosDeviceW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.LPWSTR,
                wintypes.DWORD,
            ]
            kernel32.QueryDosDeviceW.restype = wintypes.DWORD
            kernel32.GetVolumeNameForVolumeMountPointW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.LPWSTR,
                wintypes.DWORD,
            ]
            kernel32.GetVolumeNameForVolumeMountPointW.restype = wintypes.BOOL

            ntdll.NtCreateFile.argtypes = [
                ctypes.POINTER(wintypes.HANDLE),
                wintypes.DWORD,
                ctypes.POINTER(_ObjectAttributes),
                ctypes.POINTER(_IoStatusBlock),
                ctypes.POINTER(ctypes.c_longlong),
                wintypes.ULONG,
                wintypes.ULONG,
                wintypes.ULONG,
                wintypes.ULONG,
                wintypes.LPVOID,
                wintypes.ULONG,
            ]
            ntdll.NtCreateFile.restype = ctypes.c_long
            ntdll.NtQueryDirectoryFile.argtypes = [
                wintypes.HANDLE,
                wintypes.HANDLE,
                wintypes.LPVOID,
                wintypes.LPVOID,
                ctypes.POINTER(_IoStatusBlock),
                wintypes.LPVOID,
                wintypes.ULONG,
                ctypes.c_int,
                wintypes.BOOLEAN,
                ctypes.POINTER(_UnicodeString),
                wintypes.BOOLEAN,
            ]
            ntdll.NtQueryDirectoryFile.restype = ctypes.c_long
        except (AttributeError, OSError) as exc:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "required Windows filesystem symbols are unavailable",
                exc,
            ) from exc
        self._kernel32 = kernel32
        self._ntdll = ntdll
        self._functions_loaded = True

    def probe(self) -> None:
        self._load_functions()
        if ctypes.sizeof(ctypes.c_void_p) not in (4, 8):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows handle ABI is unsupported",
            )

    def _win32_error(self, message: str) -> _FilesystemFailure:
        number = ctypes.get_last_error()
        exc = OSError(number, "Windows filesystem operation failed")
        code = (
            SkillFailureCode.SOURCE_MISSING
            if number in {2, 3, 15, 21}
            else SkillFailureCode.SOURCE_UNREADABLE
        )
        return _FilesystemFailure(code, message, exc)

    def _query_dos_device(self, name: str) -> str:
        self._load_functions()
        buffer = ctypes.create_unicode_buffer(32_768)
        ctypes.set_last_error(0)
        length = self._kernel32.QueryDosDeviceW(  # type: ignore[union-attr]
            name,
            buffer,
            len(buffer),
        )
        if not length:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows DOS-device mapping could not be proven",
                OSError(ctypes.get_last_error(), "DOS-device query failed"),
            )
        raw = ctypes.wstring_at(buffer, int(length))
        mappings = tuple(item for item in raw.split("\x00") if item)
        if len(mappings) != 1:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows DOS-device mapping is ambiguous",
            )
        return mappings[0]

    def _prove_local_drive(self, anchor: str) -> None:
        if _DRIVE_ROOT.fullmatch(anchor) is None:
            raise _FilesystemFailure(
                SkillFailureCode.PATH_ESCAPE,
                "Windows volume anchor is invalid",
            )
        self._load_functions()
        drive_type = int(self._kernel32.GetDriveTypeW(anchor))  # type: ignore[union-attr]
        if drive_type == _DRIVE_REMOTE:
            raise _FilesystemFailure(
                SkillFailureCode.MOUNT_BOUNDARY_REJECTED,
                "Windows mapped or remote drive rejected",
            )
        if drive_type in {_DRIVE_UNKNOWN, _DRIVE_NO_ROOT_DIR}:
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows drive locality could not be proven",
            )
        if drive_type not in _LOCAL_DRIVE_TYPES:
            raise _FilesystemFailure(
                SkillFailureCode.MOUNT_BOUNDARY_REJECTED,
                "Windows non-local drive rejected",
            )

        drive_mapping = self._query_dos_device(anchor[:2])
        lowered = drive_mapping.casefold()
        if "mup" in lowered or "lanmanredirector" in lowered:
            raise _FilesystemFailure(
                SkillFailureCode.MOUNT_BOUNDARY_REJECTED,
                "Windows remote provider mapping rejected",
            )
        if drive_mapping.startswith("\\??\\") or drive_mapping.startswith("\\DosDevices\\"):
            raise _FilesystemFailure(
                SkillFailureCode.PATH_ALIAS_COLLISION,
                "Windows SUBST or object-manager alias rejected",
            )

        volume_name = ctypes.create_unicode_buffer(128)
        ctypes.set_last_error(0)
        if not self._kernel32.GetVolumeNameForVolumeMountPointW(  # type: ignore[union-attr]
            anchor,
            volume_name,
            len(volume_name),
        ):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows volume identity could not be proven",
                OSError(ctypes.get_last_error(), "volume identity query failed"),
            )
        guid_path = volume_name.value
        if not guid_path.startswith("\\\\?\\Volume{") or not guid_path.endswith("}\\"):
            raise _FilesystemFailure(
                SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
                "Windows volume identity is ambiguous",
            )
        volume_mapping = self._query_dos_device(guid_path[4:-1])
        if drive_mapping != volume_mapping:
            raise _FilesystemFailure(
                SkillFailureCode.PATH_ALIAS_COLLISION,
                "Windows drive uses an object-manager alias",
            )

    def open_anchor(self, anchor: str) -> object:
        self._prove_local_drive(anchor)
        self._load_functions()
        ctypes.set_last_error(0)
        handle = self._kernel32.CreateFileW(  # type: ignore[union-attr]
            anchor,
            _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        value = ctypes.cast(handle, ctypes.c_void_p).value
        if value in (None, _INVALID_HANDLE_VALUE):
            raise self._win32_error("Windows volume root is unreadable")
        return int(value)

    def _nt_open(self, parent: object, name: str, *, directory: bool) -> int:
        if not isinstance(parent, int) or not name:
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows parent handle or child name is invalid",
            )
        self._load_functions()
        name_buffer = ctypes.create_unicode_buffer(name)
        name_bytes = len(name.encode("utf-16-le", "strict"))
        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes,
            ctypes.cast(name_buffer, wintypes.LPWSTR),
        )
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            wintypes.HANDLE(parent),
            ctypes.pointer(unicode_name),
            0,
            None,
            None,
        )
        io_status = _IoStatusBlock()
        result = wintypes.HANDLE()
        options = _FILE_SYNCHRONOUS_IO_NONALERT | _FILE_OPEN_REPARSE_POINT
        options |= _FILE_DIRECTORY_FILE if directory else _FILE_NON_DIRECTORY_FILE
        desired = _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
        desired |= _FILE_LIST_DIRECTORY if directory else _FILE_READ_DATA
        status = self._ntdll.NtCreateFile(  # type: ignore[union-attr]
            ctypes.byref(result),
            desired,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            _FILE_OPEN,
            options,
            None,
            0,
        )
        if _unsigned_status(status) != _STATUS_SUCCESS:
            raise _nt_failure(status, "Windows parent-relative child open failed")
        value = ctypes.cast(result, ctypes.c_void_p).value
        if value in (None, _INVALID_HANDLE_VALUE):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows child open returned an invalid handle",
            )
        return int(value)

    def open_directory(self, parent: object, name: str) -> object:
        handle = self._nt_open(parent, name, directory=True)
        try:
            identity = self.identity(handle)
        except BaseException:
            self.close(handle)
            raise
        if identity.file_type != "directory":
            self.close(handle)
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows path component is not a directory",
            )
        return handle

    def open_entry(self, parent: object, name: str) -> object:
        try:
            return self.open_directory(parent, name)
        except _FilesystemFailure as directory_failure:
            # A non-directory is expected to reject FILE_DIRECTORY_FILE.  Any
            # security-specific failure remains terminal instead of retrying.
            if directory_failure.code in {
                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                SkillFailureCode.SOURCE_MISSING,
            }:
                raise
        handle = self._nt_open(parent, name, directory=False)
        try:
            identity = self.identity(handle)
        except BaseException:
            self.close(handle)
            raise
        if identity.file_type != "regular":
            self.close(handle)
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows special filesystem entry rejected",
            )
        return handle

    def enumerate_directory(self, handle: object) -> Iterator[FilesystemDirectoryName]:
        if not isinstance(handle, int):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows directory handle is invalid",
            )
        self._load_functions()

        def generate() -> Iterator[FilesystemDirectoryName]:
            restart = True
            while True:
                buffer = ctypes.create_string_buffer(64 * 1024)
                io_status = _IoStatusBlock()
                status = self._ntdll.NtQueryDirectoryFile(  # type: ignore[union-attr]
                    wintypes.HANDLE(handle),
                    None,
                    None,
                    None,
                    ctypes.byref(io_status),
                    buffer,
                    len(buffer),
                    _FILE_ID_BOTH_DIRECTORY_INFORMATION,
                    False,
                    None,
                    restart,
                )
                restart = False
                unsigned = _unsigned_status(status)
                if unsigned == _STATUS_NO_MORE_FILES:
                    return
                if unsigned != _STATUS_SUCCESS:
                    raise _nt_failure(status, "Windows directory enumeration failed")
                used = int(io_status.Information)
                if used <= 0 or used > len(buffer):
                    raise _FilesystemFailure(
                        SkillFailureCode.SOURCE_UNREADABLE,
                        "Windows directory enumeration returned an invalid buffer",
                    )
                offset = 0
                while offset < used:
                    if offset + 104 > used:
                        raise _FilesystemFailure(
                            SkillFailureCode.SOURCE_UNREADABLE,
                            "Windows directory entry is truncated",
                        )
                    next_offset = int.from_bytes(buffer[offset : offset + 4], "little")
                    name_length = int.from_bytes(buffer[offset + 60 : offset + 64], "little")
                    short_length = buffer.raw[offset + 68]
                    name_end = offset + 104 + name_length
                    if name_length % 2 or name_end > used:
                        raise _FilesystemFailure(
                            SkillFailureCode.INVALID_UTF8,
                            "Windows directory name is malformed",
                        )
                    try:
                        name = bytes(buffer[offset + 104 : name_end]).decode("utf-16-le", "strict")
                        alternate = (
                            bytes(buffer[offset + 70 : offset + 70 + short_length]).decode(
                                "utf-16-le",
                                "strict",
                            )
                            if short_length
                            else None
                        )
                    except UnicodeDecodeError as exc:
                        raise _FilesystemFailure(
                            SkillFailureCode.INVALID_UTF8,
                            "Windows directory name is not valid Unicode",
                            exc,
                        ) from exc
                    yield FilesystemDirectoryName(name, alternate)
                    if next_offset == 0:
                        break
                    if next_offset % 8 or next_offset < 104 or offset + next_offset > used:
                        raise _FilesystemFailure(
                            SkillFailureCode.SOURCE_UNREADABLE,
                            "Windows directory entry offset is invalid",
                        )
                    offset += next_offset

        return generate()

    def _query_info(self, handle: int, info_class: int, result: ctypes.Structure) -> None:
        self._load_functions()
        ctypes.set_last_error(0)
        if not self._kernel32.GetFileInformationByHandleEx(  # type: ignore[union-attr]
            wintypes.HANDLE(handle),
            info_class,
            ctypes.byref(result),
            ctypes.sizeof(result),
        ):
            raise self._win32_error("Windows handle identity query failed")

    def identity(self, handle: object) -> FilesystemIdentity:
        if not isinstance(handle, int):
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows filesystem handle is invalid",
            )
        file_id = _FileIdInfo()
        tag = _FileAttributeTagInfo()
        standard = _FileStandardInfo()
        basic = _FileBasicInfo()
        self._query_info(handle, _FILE_ID_INFO_CLASS, file_id)
        self._query_info(handle, _FILE_ATTRIBUTE_TAG_INFO_CLASS, tag)
        self._query_info(handle, _FILE_STANDARD_INFO_CLASS, standard)
        self._query_info(handle, _FILE_BASIC_INFO_CLASS, basic)
        if tag.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise _FilesystemFailure(
                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                "Windows reparse point rejected",
            )
        file_type = "directory" if standard.Directory else "regular"
        return FilesystemIdentity(
            platform_family=self.platform_family,
            volume_identity=f"vol:{int(file_id.VolumeSerialNumber):016x}",
            file_identity=bytes(file_id.FileId.Identifier).hex(),
            file_type=file_type,
            link_count=int(standard.NumberOfLinks),
            size=int(standard.EndOfFile),
            modified_ns=int(basic.LastWriteTime) * 100,
            changed_ns=int(basic.ChangeTime) * 100,
        )

    def read_file(self, handle: object, maximum_bytes: int) -> bytes:
        if not isinstance(handle, int) or maximum_bytes < 1:
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_UNREADABLE,
                "Windows source read request is invalid",
            )
        self._load_functions()
        new_position = ctypes.c_longlong()
        ctypes.set_last_error(0)
        if not self._kernel32.SetFilePointerEx(  # type: ignore[union-attr]
            wintypes.HANDLE(handle),
            0,
            ctypes.byref(new_position),
            0,
        ):
            raise self._win32_error("Windows source seek failed")
        chunks: list[bytes] = []
        remaining = maximum_bytes
        while remaining:
            size = min(remaining, 64 * 1024)
            buffer = ctypes.create_string_buffer(size)
            read = wintypes.DWORD()
            ctypes.set_last_error(0)
            if not self._kernel32.ReadFile(  # type: ignore[union-attr]
                wintypes.HANDLE(handle),
                buffer,
                size,
                ctypes.byref(read),
                None,
            ):
                raise self._win32_error("Windows source read failed")
            count = int(read.value)
            if count == 0:
                break
            chunks.append(buffer.raw[:count])
            remaining -= count
        return b"".join(chunks)

    def close(self, handle: object) -> None:
        if not isinstance(handle, int):
            return
        try:
            self._load_functions()
            self._kernel32.CloseHandle(wintypes.HANDLE(handle))  # type: ignore[union-attr]
        except BaseException:
            pass


__all__ = ["WindowsSecureFilesystemAdapter"]
