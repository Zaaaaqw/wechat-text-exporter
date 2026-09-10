import ctypes
from ctypes import wintypes
from pathlib import Path

import pytest

import wtx.discovery_windows as discovery_windows


class FakeFunction:
    def __init__(self, callback):
        self.callback = callback
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.callback(*args)


class FakeKernel32:
    def __init__(self, snapshot_handle, process_handle):
        self.snapshot_handle = snapshot_handle
        self.process_handle = process_handle
        self.closed = []
        self.queried_handles = []
        self.CreateToolhelp32Snapshot = FakeFunction(
            lambda _flags, _pid: self.snapshot_handle
        )
        self.Process32FirstW = FakeFunction(self._first)
        self.Process32NextW = FakeFunction(lambda _snapshot, _entry: False)
        self.OpenProcess = FakeFunction(
            lambda _rights, _inherit, _pid: self.process_handle
        )
        self.QueryFullProcessImageNameW = FakeFunction(self._query_image)
        self.CloseHandle = FakeFunction(self._close)

    def _first(self, _snapshot, entry_pointer):
        entry = ctypes.cast(
            entry_pointer,
            ctypes.POINTER(discovery_windows.PROCESSENTRY32W),
        ).contents
        entry.th32ProcessID = 99
        entry.szExeFile = "Weixin.exe"
        return True

    def _query_image(self, handle, _flags, buffer, capacity_pointer):
        self.queried_handles.append(handle)
        buffer.value = r"C:\Tencent\Weixin.exe"
        capacity_pointer._obj.value = len(buffer.value)
        return True

    def _close(self, handle):
        self.closed.append(handle)
        return True


class FakeVersionApi:
    def __init__(self):
        self.GetFileVersionInfoSizeW = FakeFunction(lambda _path, _unused: 0)
        self.GetFileVersionInfoW = FakeFunction(
            lambda _path, _handle, _size, _buffer: False
        )
        self.VerQueryValueW = FakeFunction(
            lambda _buffer, _key, _pointer, _length: False
        )


def test_process_api_preserves_pointer_sized_handles_and_defines_signatures():
    snapshot_handle = 0x1_0000_0001
    process_handle = 0x1_0000_0002
    api = FakeKernel32(snapshot_handle, process_handle)

    assert tuple(discovery_windows._enumerate_windows_processes(kernel32=api)) == (
        (99, Path(r"C:\Tencent\Weixin.exe")),
    )
    assert api.queried_handles == [process_handle]
    assert api.closed == [process_handle, snapshot_handle]
    assert discovery_windows.INVALID_HANDLE_VALUE == wintypes.HANDLE(-1).value
    assert api.CreateToolhelp32Snapshot.argtypes == [wintypes.DWORD, wintypes.DWORD]
    assert api.CreateToolhelp32Snapshot.restype is wintypes.HANDLE
    assert api.Process32FirstW.argtypes == [
        wintypes.HANDLE,
        ctypes.POINTER(discovery_windows.PROCESSENTRY32W),
    ]
    assert api.Process32FirstW.restype is wintypes.BOOL
    assert api.Process32NextW.argtypes == api.Process32FirstW.argtypes
    assert api.Process32NextW.restype is wintypes.BOOL
    assert api.OpenProcess.argtypes == [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    assert api.OpenProcess.restype is wintypes.HANDLE
    assert api.QueryFullProcessImageNameW.argtypes == [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        wintypes.LPDWORD,
    ]
    assert api.QueryFullProcessImageNameW.restype is wintypes.BOOL
    assert api.CloseHandle.argtypes == [wintypes.HANDLE]
    assert api.CloseHandle.restype is wintypes.BOOL


def test_invalid_snapshot_handle_raises_without_closing_it():
    api = FakeKernel32(discovery_windows.INVALID_HANDLE_VALUE, 0)

    with pytest.raises(OSError):
        tuple(discovery_windows._enumerate_windows_processes(kernel32=api))

    assert api.closed == []


def test_invalid_process_handle_is_not_queried_or_closed():
    snapshot_handle = 0x1_0000_0001
    api = FakeKernel32(snapshot_handle, discovery_windows.INVALID_HANDLE_VALUE)

    assert tuple(discovery_windows._enumerate_windows_processes(kernel32=api)) == ()
    assert api.queried_handles == []
    assert api.closed == [snapshot_handle]


def test_version_api_defines_signatures_before_reporting_failure():
    api = FakeVersionApi()

    with pytest.raises(OSError):
        discovery_windows.get_file_version(Path("Weixin.exe"), version_api=api)

    assert api.GetFileVersionInfoSizeW.argtypes == [
        wintypes.LPCWSTR,
        wintypes.LPDWORD,
    ]
    assert api.GetFileVersionInfoSizeW.restype is wintypes.DWORD
    assert api.GetFileVersionInfoW.argtypes == [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
    ]
    assert api.GetFileVersionInfoW.restype is wintypes.BOOL
    assert api.VerQueryValueW.argtypes == [
        wintypes.LPCVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.UINT),
    ]
    assert api.VerQueryValueW.restype is wintypes.BOOL


def test_command_line_query_uses_trusted_absolute_system_powershell(monkeypatch):
    calls = []
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.delenv("PROCESSOR_ARCHITEW6432", raising=False)

    class Completed:
        returncode = 0
        stdout = "metadata"

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return Completed()

    monkeypatch.setattr(discovery_windows.subprocess, "run", run)

    assert discovery_windows._read_windows_process_command_line(99) == "metadata"
    assert calls[0][0][0] == (
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    assert Path(calls[0][0][0]).is_absolute()


def test_trusted_powershell_uses_sysnative_from_32_bit_process(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("PROCESSOR_ARCHITEW6432", "AMD64")

    assert discovery_windows._trusted_powershell_path() == Path(
        r"C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    )
