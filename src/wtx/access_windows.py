"""Win32 read-only process-memory boundary used by :mod:`wtx.access`."""

import ctypes
import os
from ctypes import wintypes

from .access import (
    ALLOWED_PROCESS_ACCESS,
    PROCESS_QUERY_LIMITED_INFORMATION,
    ReadableRegion,
)
from .access_errors import ERROR_INVALID_PARAMETER, Win32ProcessError


MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
STILL_ACTIVE = 259
_INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
_READABLE_PROTECTIONS = {
    PAGE_READONLY,
    PAGE_READWRITE,
    PAGE_WRITECOPY,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
}


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", wintypes.LPVOID),
        ("AllocationBase", wintypes.LPVOID),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


def _valid_handle(handle) -> bool:
    return handle not in (None, 0, _INVALID_HANDLE_VALUE)


def _configure(kernel32) -> None:
    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = wintypes.DWORD
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.LPVOID,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE,
        wintypes.LPDWORD,
    ]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    memory_info = getattr(kernel32, "K32GetProcessMemoryInfo", None)
    if memory_info is not None:
        memory_info.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
            wintypes.DWORD,
        ]
        memory_info.restype = wintypes.BOOL


class WindowsReadableRegionSource:
    def __init__(
        self, kernel32=None, process_enumerator=None, working_set_reader=None
    ) -> None:
        if kernel32 is None:
            if os.name != "nt":
                raise OSError("Windows process memory is unavailable")
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _configure(kernel32)
        self._kernel32 = kernel32
        self._process_enumerator = process_enumerator
        self._working_set_reader = working_set_reader
        self._telemetry = {
            "candidate_processes": 0,
            "open_attempts": 0,
            "opened_processes": 0,
            "open_failures": 0,
            "readable_regions": 0,
            "virtual_query_failures": 0,
            "read_attempts": 0,
            "read_successes": 0,
            "read_failures": 0,
        }

    def telemetry(self):
        """Return aggregate counters only; never addresses, paths or material."""

        return dict(self._telemetry)

    def candidate_pids(self, discovery):
        """Return every peer process for the exact discovered executable."""

        from .discovery_windows import _enumerate_windows_processes

        expected = os.path.normcase(os.path.abspath(str(discovery.executable)))
        peers = []
        try:
            enumerate_processes = (
                self._process_enumerator or _enumerate_windows_processes
            )
            for pid, executable in enumerate_processes():
                observed = os.path.normcase(os.path.abspath(str(executable)))
                if observed == expected and pid > 0:
                    peers.append(int(pid))
        except OSError:
            peers = []
        peers.append(discovery.pid)
        read_working_set = self._working_set_reader or self._working_set

        def ranking(pid):
            try:
                size = max(0, int(read_working_set(pid)))
            except (OSError, TypeError, ValueError):
                size = 0
            return (-size, pid)

        ordered = tuple(sorted(set(peers), key=ranking))
        self._telemetry["candidate_processes"] = len(ordered)
        return ordered

    def _working_set(self, pid):
        query = getattr(self._kernel32, "K32GetProcessMemoryInfo", None)
        if query is None:
            return 0
        handle = self._kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        if not _valid_handle(handle):
            return 0
        try:
            counters = PROCESS_MEMORY_COUNTERS_EX()
            counters.cb = ctypes.sizeof(counters)
            if not query(
                handle,
                ctypes.byref(counters),
                ctypes.sizeof(counters),
            ):
                return 0
            return int(counters.WorkingSetSize)
        finally:
            self._kernel32.CloseHandle(handle)

    def open_process(self, pid: int, access_mask: int):
        if access_mask != ALLOWED_PROCESS_ACCESS:
            raise ValueError("only read/query process access is permitted")
        self._telemetry["open_attempts"] += 1
        handle = self._kernel32.OpenProcess(access_mask, False, int(pid))
        if not _valid_handle(handle):
            self._telemetry["open_failures"] += 1
            raise Win32ProcessError("OpenProcess", self._kernel32.GetLastError())
        self._telemetry["opened_processes"] += 1
        return WindowsReadableProcess(self._kernel32, handle, self._telemetry)


class WindowsReadableProcess:
    def __init__(self, kernel32, handle, telemetry=None) -> None:
        self._kernel32 = kernel32
        self._handle = handle
        self._telemetry = telemetry

    def readable_regions(self):
        address = 0
        maximum = ctypes.c_size_t(-1).value
        queried_any_region = False
        while address < maximum:
            information = MEMORY_BASIC_INFORMATION()
            queried = self._kernel32.VirtualQueryEx(
                self._handle,
                ctypes.c_void_p(address),
                ctypes.byref(information),
                ctypes.sizeof(information),
            )
            if not queried:
                error_code = int(self._kernel32.GetLastError())
                if error_code == ERROR_INVALID_PARAMETER and queried_any_region:
                    break
                if self._telemetry is not None:
                    self._telemetry["virtual_query_failures"] += 1
                raise Win32ProcessError("VirtualQueryEx", error_code)
            queried_any_region = True
            base = int(information.BaseAddress or address)
            size = int(information.RegionSize)
            if size <= 0:
                break
            protection = int(information.Protect)
            if (
                information.State == MEM_COMMIT
                and not protection & PAGE_GUARD
                and (protection & 0xFF) in _READABLE_PROTECTIONS
            ):
                if self._telemetry is not None:
                    self._telemetry["readable_regions"] += 1
                yield ReadableRegion(base, size)
            next_address = base + size
            if next_address <= address:
                break
            address = next_address

    def read(self, address: int, size: int) -> bytes:
        if size <= 0:
            return b""
        if self._telemetry is not None:
            self._telemetry["read_attempts"] += 1
        buffer = ctypes.create_string_buffer(size)
        count = ctypes.c_size_t()
        succeeded = self._kernel32.ReadProcessMemory(
            self._handle,
            ctypes.c_void_p(address),
            buffer,
            size,
            ctypes.byref(count),
        )
        if not succeeded and count.value == 0:
            if self._telemetry is not None:
                self._telemetry["read_failures"] += 1
            raise Win32ProcessError(
                "ReadProcessMemory",
                self._kernel32.GetLastError(),
            )
        if self._telemetry is not None:
            self._telemetry["read_successes"] += 1
        return buffer.raw[: count.value]

    def is_alive(self) -> bool:
        exit_code = wintypes.DWORD()
        succeeded = self._kernel32.GetExitCodeProcess(
            self._handle,
            ctypes.byref(exit_code),
        )
        if not succeeded:
            raise Win32ProcessError(
                "GetExitCodeProcess",
                self._kernel32.GetLastError(),
            )
        return exit_code.value == STILL_ACTIVE

    def close(self) -> None:
        if _valid_handle(self._handle):
            self._kernel32.CloseHandle(self._handle)
            self._handle = None
