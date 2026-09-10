"""Discover the supported Weixin process and its current account directory."""

import ctypes
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Protocol, Sequence, Tuple

try:
    import winreg
except ImportError:  # pragma: no cover - available on the supported platform
    winreg = None


SUPPORTED_WECHAT_VERSION = "4.1.13.63"
CONFIG_SCAN_MAX_DEPTH = 3
CONFIG_SCAN_MAX_BYTES = 10 * 1024 * 1024

_REQUIRED_DATABASE_ROLES = ("message", "contact", "session")
_PATH_KEY_PARTS = ("path", "dir", "save")
_CONFIG_VALUE = re.compile(r"^\s*([^=:#]+?)\s*[:=]\s*(.*?)\s*$")
_XML_VALUE = re.compile(r"<([^<>]*(?:path|dir|save)[^<>]*)>(.*?)</\1>", re.I)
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


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    executable: Path
    version: str
    account_id: Optional[str] = None


@dataclass(frozen=True)
class DiscoveryResult:
    executable: Path
    version: str
    pid: int
    account_id: str
    account_root: Path
    db_storage: Path


class DiscoveryError(RuntimeError):
    """A stable diagnostic raised when discovery cannot produce a result."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        message = code if not detail else "{}: {}".format(code, detail)
        super().__init__(message)


class ProcessSource(Protocol):
    def running_wechat(self) -> Sequence[ProcessInfo]:
        ...


class ConfigSource(Protocol):
    def candidate_roots(self) -> Sequence[Path]:
        ...


class RegistrySource(Protocol):
    def candidate_roots(self) -> Sequence[Path]:
        ...


def validate_account_root(path: Path) -> bool:
    """Return whether *path* has all database-role directories."""

    try:
        db_storage = Path(path) / "db_storage"
        return db_storage.is_dir() and all(
            (db_storage / role).is_dir() for role in _REQUIRED_DATABASE_ROLES
        )
    except OSError:
        return False


def discover_current_account(
    processes: ProcessSource,
    configs: ConfigSource,
    registry: RegistrySource,
    manual_path: Optional[Path] = None,
    *,
    default_roots: Optional[Sequence[Path]] = None,
) -> DiscoveryResult:
    """Find the running supported process and its structurally valid account."""

    running = tuple(
        process
        for process in processes.running_wechat()
        if Path(process.executable).name.casefold() == "weixin.exe"
    )
    if not running:
        raise DiscoveryError("PROCESS_NOT_FOUND")

    supported = tuple(
        sorted(
            (
                item
                for item in running
                if item.version == SUPPORTED_WECHAT_VERSION
            ),
            key=lambda item: (
                item.pid,
                os.path.normcase(os.path.abspath(str(item.executable))),
            ),
        )
    )
    if not supported:
        versions = ", ".join(sorted({item.version for item in running}))
        raise DiscoveryError("UNSUPPORTED_VERSION", versions)

    hinted = []
    for item in supported:
        account_id = (
            _normalize_account_id(item.account_id)
            if item.account_id is not None
            else None
        )
        if account_id is not None:
            hinted.append((item, account_id))
    if len({account_id.casefold() for _, account_id in hinted}) > 1:
        raise DiscoveryError("AMBIGUOUS_ACCOUNT")
    if hinted:
        process, account_id = hinted[0]
    else:
        process, account_id = supported[0], None

    # Sources are deliberately evaluated lazily to preserve precedence and to
    # prevent any configuration/content traversal for an unsupported version.
    source_groups = (
        configs.candidate_roots,
        registry.candidate_roots,
        lambda: (
            tuple(default_roots)
            if default_roots is not None
            else default_account_roots()
        ),
    )
    for load_candidates in source_groups:
        account_root = _first_valid_account(
            load_candidates(), account_id
        )
        if account_root is not None:
            return _result_for(process, account_root)

    if manual_path is not None:
        account_root = Path(manual_path)
        if validate_account_root(account_root):
            return _result_for(process, account_root)

    raise DiscoveryError("ACCOUNT_NOT_FOUND")


def _result_for(process: ProcessInfo, account_root: Path) -> DiscoveryResult:
    root = account_root.resolve()
    return DiscoveryResult(
        executable=Path(process.executable),
        version=process.version,
        pid=process.pid,
        account_id=root.name,
        account_root=root,
        db_storage=root / "db_storage",
    )


def _first_valid_account(
    candidates: Iterable[Path], account_id: Optional[str]
) -> Optional[Path]:
    for candidate in candidates:
        accounts = tuple(_account_roots_from_candidate(Path(candidate)))
        valid = [account for account in accounts if validate_account_root(account)]
        if account_id:
            selected = next(
                (
                    account
                    for account in valid
                    if account.name.casefold() == account_id.casefold()
                ),
                None,
            )
            if selected is not None:
                return selected
            # A process account hint prevents selecting stale candidates from
            # either broad data directories or higher-priority direct paths.
            continue
        if valid:
            return valid[0]
    return None


def _account_roots_from_candidate(candidate: Path) -> Iterator[Path]:
    seen = set()

    def emit(path: Path) -> Iterator[Path]:
        key = os.path.normcase(os.path.abspath(str(path)))
        if key not in seen:
            seen.add(key)
            yield path

    yield from emit(candidate)
    if candidate.name.casefold() == "db_storage":
        yield from emit(candidate.parent)

    containers = [candidate]
    for name in ("xwechat_files", "WeChat Files"):
        child = candidate / name
        if child.is_dir():
            containers.append(child)

    for container in containers:
        try:
            children = sorted(
                (item for item in container.iterdir() if item.is_dir()),
                key=lambda item: item.name.casefold(),
            )
        except OSError:
            continue
        for child in children:
            yield from emit(child)


def default_account_roots() -> Tuple[Path, ...]:
    """Return common account containers under the current user profile only."""

    roots = []
    profile = os.environ.get("USERPROFILE")
    appdata = os.environ.get("APPDATA")
    local_appdata = os.environ.get("LOCALAPPDATA")
    if profile:
        documents = Path(profile) / "Documents"
        roots.extend((documents / "xwechat_files", documents / "WeChat Files"))
    if appdata:
        roots.extend(
            (
                Path(appdata) / "Tencent" / "WeChat" / "xwechat_files",
                Path(appdata) / "Tencent" / "Weixin" / "xwechat_files",
            )
        )
    if local_appdata:
        roots.extend(
            (
                Path(local_appdata) / "Tencent" / "WeChat" / "xwechat_files",
                Path(local_appdata) / "Tencent" / "Weixin" / "xwechat_files",
            )
        )
    return _unique_paths(roots)


class CurrentUserConfigSource:
    """Read path-like values from bounded current-user configuration trees."""

    def __init__(
        self,
        roots: Optional[Sequence[Path]] = None,
        max_depth: int = CONFIG_SCAN_MAX_DEPTH,
        max_bytes: int = CONFIG_SCAN_MAX_BYTES,
    ) -> None:
        self._roots = (
            tuple(Path(path) for path in roots)
            if roots is not None
            else _current_user_config_roots()
        )
        self.max_depth = min(max(0, max_depth), CONFIG_SCAN_MAX_DEPTH)
        self.max_bytes = min(max(0, max_bytes), CONFIG_SCAN_MAX_BYTES)
        self.bytes_read = 0

    def candidate_roots(self) -> Tuple[Path, ...]:
        candidates = []
        self.bytes_read = 0
        for root in self._roots:
            for config_file in _walk_files(root, self.max_depth):
                remaining = self.max_bytes - self.bytes_read
                if remaining <= 0:
                    return _unique_paths(candidates)
                try:
                    with config_file.open("rb") as stream:
                        payload = stream.read(remaining)
                except OSError:
                    continue
                self.bytes_read += len(payload)
                text = _decode_config(payload)
                for value in _path_values(text):
                    candidate = _path_from_value(value, config_file.parent)
                    if candidate is not None:
                        candidates.append(candidate)
        return _unique_paths(candidates)


def _current_user_config_roots() -> Tuple[Path, ...]:
    roots = []
    for variable in ("APPDATA", "LOCALAPPDATA"):
        value = os.environ.get(variable)
        if not value:
            continue
        base = Path(value) / "Tencent"
        roots.extend((base / "WeChat", base / "Weixin", base / "xwechat"))
    return _unique_paths(roots)


def _walk_files(root: Path, max_depth: int) -> Iterator[Path]:
    def visit(directory: Path, depth: int) -> Iterator[Path]:
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name.casefold())
        except OSError:
            return
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file():
                    yield entry
                elif entry.is_dir() and depth < max_depth:
                    yield from visit(entry, depth + 1)
            except OSError:
                continue

    yield from visit(root, 0)


def _decode_config(payload: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "gb18030"):
        try:
            return payload.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            pass
    return payload.decode("utf-8", errors="ignore")


def _path_values(text: str) -> Iterator[str]:
    try:
        document = json.loads(text)
    except (TypeError, ValueError):
        document = None
    if document is not None:
        yield from _json_path_values(document)

    for line in text.splitlines():
        match = _CONFIG_VALUE.match(line)
        if match and _is_path_key(match.group(1)):
            yield match.group(2).strip().strip("\"'")
    for match in _XML_VALUE.finditer(text):
        yield match.group(2).strip()


def _json_path_values(value, key: str = "") -> Iterator[str]:
    if isinstance(value, dict):
        for child_key, child_value in value.items():
            yield from _json_path_values(child_value, str(child_key))
    elif isinstance(value, list):
        for item in value:
            yield from _json_path_values(item, key)
    elif isinstance(value, str) and _is_path_key(key):
        yield value


def _is_path_key(key: str) -> bool:
    lowered = key.casefold()
    return any(part in lowered for part in _PATH_KEY_PARTS)


def _path_from_value(value: str, relative_to: Path) -> Optional[Path]:
    cleaned = os.path.expandvars(os.path.expanduser(value.strip().strip("\"'")))
    if not cleaned or "\x00" in cleaned:
        return None
    path = Path(cleaned)
    if not path.is_absolute():
        path = relative_to / path
    return path


class CurrentUserRegistrySource:
    """Read path-like values from known Weixin keys in HKEY_CURRENT_USER."""

    DEFAULT_KEY_PATHS = (
        r"Software\Tencent\WeChat",
        r"Software\Tencent\Weixin",
        r"Software\Tencent\xwechat",
    )

    def __init__(
        self,
        key_paths: Optional[Sequence[str]] = None,
        registry_module=None,
    ) -> None:
        self._key_paths = tuple(key_paths or self.DEFAULT_KEY_PATHS)
        self._registry = registry_module if registry_module is not None else winreg

    def candidate_roots(self) -> Tuple[Path, ...]:
        if self._registry is None:
            return ()
        candidates = []
        allowed_types = {
            getattr(self._registry, "REG_SZ", object()),
            getattr(self._registry, "REG_EXPAND_SZ", object()),
        }
        for key_path in self._key_paths:
            try:
                key_context = self._registry.OpenKey(
                    self._registry.HKEY_CURRENT_USER, key_path
                )
                with key_context as key:
                    index = 0
                    while True:
                        try:
                            name, value, value_type = self._registry.EnumValue(key, index)
                        except OSError:
                            break
                        index += 1
                        if (
                            _is_path_key(str(name))
                            and isinstance(value, str)
                            and value_type in allowed_types
                        ):
                            candidate = _path_from_value(value, Path.home())
                            if candidate is not None:
                                candidates.append(candidate)
            except OSError:
                continue
        return _unique_paths(candidates)


def _unique_paths(paths: Iterable[Path]) -> Tuple[Path, ...]:
    result = []
    seen = set()
    for path in paths:
        path = Path(path)
        key = os.path.normcase(os.path.abspath(str(path)))
        if key in seen:
            continue
        seen.add(key)
        result.append(path)
    return tuple(result)


def resolve_current_account_hint(pid: int, executable: Path) -> Optional[str]:
    """Read account metadata from the running process command line, if exposed."""

    try:
        command_line = _read_windows_process_command_line(pid)
    except (OSError, subprocess.SubprocessError):
        return None
    for match in _ACCOUNT_HINT_OPTION.finditer(command_line):
        account_id = _normalize_account_id(match.group(1) or match.group(2))
        if account_id is not None:
            return account_id
    for match in _ACCOUNT_PATH_OPTION.finditer(command_line):
        account_id = _account_id_from_metadata_path(
            match.group(1) or match.group(2), Path(executable).parent
        )
        if account_id is not None:
            return account_id
    return None


def _normalize_account_id(value: str) -> Optional[str]:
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
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        universal_newlines=True,
        timeout=3,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if completed.returncode != 0:
        raise OSError("process command-line metadata query failed")
    return completed.stdout


class WindowsProcessSource:
    """Enumerate Weixin.exe and read its file version through Win32 APIs."""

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
            if version == SUPPORTED_WECHAT_VERSION:
                try:
                    account_id = self._resolve_account_hint(pid, path)
                except (OSError, subprocess.SubprocessError):
                    pass
                if account_id is not None:
                    account_id = _normalize_account_id(account_id)
            found.append(
                ProcessInfo(
                    pid=pid,
                    executable=path,
                    version=version,
                    account_id=account_id,
                )
            )
        return tuple(found)


def get_file_version(executable: Path) -> str:
    """Read the four-part Windows file version via version.dll and ctypes."""

    if os.name != "nt":
        raise OSError("Windows version resources are unavailable")

    from ctypes import wintypes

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

    version_api = ctypes.WinDLL("version", use_last_error=True)
    size = version_api.GetFileVersionInfoSizeW(str(executable), None)
    if not size:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(size)
    if not version_api.GetFileVersionInfoW(str(executable), 0, size, buffer):
        raise ctypes.WinError(ctypes.get_last_error())

    info_pointer = ctypes.c_void_p()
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


def _enumerate_windows_processes() -> Iterator[Tuple[int, Path]]:
    if os.name != "nt":
        return

    from ctypes import wintypes

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    MAX_PATH_CHARS = 32768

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

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        has_entry = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while has_entry:
            if entry.szExeFile.casefold() == "weixin.exe":
                handle = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION, False, entry.th32ProcessID
                )
                if handle:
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
