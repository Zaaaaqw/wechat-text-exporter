"""Windows process, version-resource, and command-line metadata readers."""

import ctypes
import os
import re
import subprocess
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Tuple

from .discovery_sources import (
    _account_roots_from_candidate,
    _path_from_value,
    validate_account_root,
)


SUPPORTED_WECHAT_VERSION = "4.1.13.63"
SUPPORTED_WECHAT_VERSIONS = frozenset((
    SUPPORTED_WECHAT_VERSION, "4.1.13.65", "4.1.15.6", "4.1.15.9",
))

_ACCOUNT_HINT_OPTION = re.compile(
    r"(?:^|\s)(?:--?|/)(?:account(?:[-_]id)?|wxid|user[-_]id)"
    r"(?:\s*[=:]\s*|\s+)(?:\"([^\"]+)\"|([^\s]+))",
    re.I,
)
_ACCOUNT_PATH_OPTION = re.compile(
    r"(?:^|\s)(?:--?|/)[\w-]*(?:path|dir|save|profile)[\w-]*"
    r"(?:\s*[=:]\s*|\s+)(?:\"([^\"]+)\"|([^\s]+))",
    re.I,
)

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
MAX_PATH_CHARS = 32768


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    executable: Path
    version: str
    account_id: Optional[str] = None


class VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", wintypes.DWORD),
        ("dwStrucVersion", wintypes.DWORD),
        ("dwFileVersionMS", wintypes.DWORD),
        ("dwFileVersionLS", wintypes.DWORD),
        ("dwProductVersionMS", wintypes.DWORD),
        ("dwProductVersionLS", wintypes.DWORD),
        ("dwFileFlagsMask", wintypes.DWORD),
        ("dwFileFlags", wintypes.DWORD),
        ("dwFileOS", wintypes.DWORD),
        ("dwFileType", wintypes.DWORD),
        ("dwFileSubtype", wintypes.DWORD),
        ("dwFileDateMS", wintypes.DWORD),
        ("dwFileDateLS", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def resolve_current_account_hint(pid: int, executable: Path) -> Optional[str]:
    """Read account metadata from the running process command line, if exposed."""

    try:
        command_line = _read_windows_process_command_line(pid)
    except (OSError, subprocess.SubprocessError):
        return None
    for match in _ACCOUNT_HINT_OPTION.finditer(command_line):
        account_id = normalize_account_id(match.group(1) or match.group(2))
        if account_id is not None:
            return account_id
    for match in _ACCOUNT_PATH_OPTION.finditer(command_line):
        account_id = _account_id_from_metadata_path(
            match.group(1) or match.group(2), Path(executable).parent
        )
        if account_id is not None:
            return account_id
    return None


def normalize_account_id(value: str) -> Optional[str]:
    account_id = value.strip().strip("\"'")
    if (
        not account_id
        or account_id in (".", "..")
        or "\x00" in account_id
        or any(separator in account_id for separator in ("/", "\\"))
    ):
        return None
    return account_id


def _account_id_from_metadata_path(value: str, relative_to: Path) -> Optional[str]:
    candidate = _path_from_value(value, relative_to)
    if candidate is None:
        return None
    valid = [
        account
        for account in _account_roots_from_candidate(candidate)
        if validate_account_root(account)
    ]
    account_ids = {account.name.casefold(): account.name for account in valid}
    if len(account_ids) == 1:
        return next(iter(account_ids.values()))
    return None


def _trusted_powershell_path() -> Path:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    if not root.is_absolute():
        root = Path(r"C:\Windows")
    system_directory = (
        "Sysnative" if os.environ.get("PROCESSOR_ARCHITEW6432") else "System32"
    )
    return root / system_directory / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def _read_windows_process_command_line(pid: int) -> str:
    """Query command-line metadata read-only through the Windows CIM provider."""

    if os.name != "nt":
        raise OSError("Windows process metadata is unavailable")
    process_id = int(pid)
    if process_id <= 0:
        raise OSError("invalid process identifier")
    script = (
        "$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {}' "
        "-ErrorAction Stop; if ($null -ne $p.CommandLine) "
        "{{ [Console]::Out.Write($p.CommandLine) }}"
    ).format(process_id)
    completed = subprocess.run(
        [
            str(_trusted_powershell_path()),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        universal_newlines=True,
        errors="replace",
        timeout=3,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if completed.returncode != 0:
        raise OSError("process command-line metadata query failed")
    return completed.stdout


class WindowsProcessSource:
    """Enumerate the target process and read version/account metadata."""

    def __init__(
        self,
        process_enumerator: Optional[Callable[[], Iterable[Tuple[int, Path]]]] = None,
        version_reader: Optional[Callable[[Path], str]] = None,
        account_hint_resolver: Optional[
            Callable[[int, Path], Optional[str]]
        ] = None,
    ) -> None:
        self._enumerate = process_enumerator or _enumerate_windows_processes
        self._read_version = version_reader or get_file_version
        self._resolve_account_hint = (
            account_hint_resolver
            if account_hint_resolver is not None
            else resolve_current_account_hint
        )

    def running_wechat(self) -> Tuple[ProcessInfo, ...]:
        found = []
        for pid, executable in self._enumerate():
            path = Path(executable)
            if path.name.casefold() != "weixin.exe":
                continue
            try:
                version = self._read_version(path)
            except OSError:
                continue
            account_id = None
            if version in SUPPORTED_WECHAT_VERSIONS:
                try:
                    account_id = self._resolve_account_hint(pid, path)
                except (OSError, subprocess.SubprocessError):
                    pass
                if account_id is not None:
                    account_id = normalize_account_id(account_id)
            found.append(ProcessInfo(pid, path, version, account_id))
        return tuple(found)


def _configure_version_api(version_api) -> None:
    version_api.GetFileVersionInfoSizeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPDWORD,
    ]
    version_api.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    version_api.GetFileVersionInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
    ]
    version_api.GetFileVersionInfoW.restype = wintypes.BOOL
    version_api.VerQueryValueW.argtypes = [
        wintypes.LPCVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.UINT),
    ]
    version_api.VerQueryValueW.restype = wintypes.BOOL


def get_file_version(executable: Path, version_api=None) -> str:
    """Read the four-part Windows file version via version.dll and ctypes."""

    if version_api is None:
        if os.name != "nt":
            raise OSError("Windows version resources are unavailable")
        version_api = ctypes.WinDLL("version", use_last_error=True)
    _configure_version_api(version_api)
    size = version_api.GetFileVersionInfoSizeW(str(executable), None)
    if not size:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(size)
    if not version_api.GetFileVersionInfoW(str(executable), 0, size, buffer):
        raise ctypes.WinError(ctypes.get_last_error())

    info_pointer = wintypes.LPVOID()
    info_length = wintypes.UINT()
    if not version_api.VerQueryValueW(
        buffer, "\\", ctypes.byref(info_pointer), ctypes.byref(info_length)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    if info_length.value < ctypes.sizeof(VS_FIXEDFILEINFO):
        raise OSError("invalid Windows version resource")
    info = ctypes.cast(info_pointer, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
    if info.dwSignature != 0xFEEF04BD:
        raise OSError("invalid Windows version signature")
    parts = (
        info.dwFileVersionMS >> 16,
        info.dwFileVersionMS & 0xFFFF,
        info.dwFileVersionLS >> 16,
        info.dwFileVersionLS & 0xFFFF,
    )
    return ".".join(str(part) for part in parts)


def _configure_kernel32(kernel32) -> None:
    entry_pointer = ctypes.POINTER(PROCESSENTRY32W)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, entry_pointer]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, entry_pointer]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        wintypes.LPDWORD,
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL


def _is_valid_handle(handle) -> bool:
    return handle not in (None, 0, INVALID_HANDLE_VALUE)


def _enumerate_windows_processes(kernel32=None) -> Iterator[Tuple[int, Path]]:
    if kernel32 is None:
        if os.name != "nt":
            return
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_kernel32(kernel32)
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not _is_valid_handle(snapshot):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        has_entry = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while has_entry:
            if entry.szExeFile.casefold() == "weixin.exe":
                handle = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    False,
                    entry.th32ProcessID,
                )
                if _is_valid_handle(handle):
                    try:
                        capacity = wintypes.DWORD(MAX_PATH_CHARS)
                        buffer = ctypes.create_unicode_buffer(MAX_PATH_CHARS)
                        if kernel32.QueryFullProcessImageNameW(
                            handle, 0, buffer, ctypes.byref(capacity)
                        ):
                            yield entry.th32ProcessID, Path(buffer.value)
                    finally:
                        kernel32.CloseHandle(handle)
            has_entry = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
