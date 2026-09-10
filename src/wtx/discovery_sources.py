"""Bounded current-user configuration and registry path discovery."""

import json
import os
import re
from pathlib import Path
from typing import Iterable, Iterator, Optional, Sequence, Tuple

try:
    import winreg
except ImportError:  # pragma: no cover - available on the supported platform
    winreg = None


CONFIG_SCAN_MAX_DEPTH = 3
CONFIG_SCAN_MAX_BYTES = 10 * 1024 * 1024
CONFIG_SCAN_MAX_ENTRIES = 4096

_REQUIRED_DATABASE_ROLES = ("message", "contact", "session")
_PATH_KEY_PARTS = ("path", "dir", "save")
_CONFIG_VALUE = re.compile(r"^\s*([^=:#]+?)\s*[:=]\s*(.*?)\s*$")
_XML_VALUE = re.compile(r"<([^<>]*(?:path|dir|save)[^<>]*)>(.*?)</\1>", re.I)


def validate_account_root(path: Path) -> bool:
    """Return whether *path* has all database-role directories."""

    try:
        db_storage = Path(path) / "db_storage"
        return db_storage.is_dir() and all(
            (db_storage / role).is_dir() for role in _REQUIRED_DATABASE_ROLES
        )
    except OSError:
        return False


def _bounded_sorted_entries(
    directory: Path, limit: int
) -> Tuple[Tuple[os.DirEntry, ...], bool]:
    entries = []
    if limit <= 0:
        return (), False
    try:
        with os.scandir(directory) as scanned:
            for entry in scanned:
                if len(entries) >= limit:
                    return (), True
                entries.append(entry)
    except OSError:
        return (), False
    return (
        tuple(
            sorted(
                entries,
                key=lambda entry: (
                    entry.name.casefold(),
                    os.path.normcase(os.path.abspath(entry.path)).casefold(),
                ),
            )
        ),
        False,
    )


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

    remaining = CONFIG_SCAN_MAX_ENTRIES
    for container in containers:
        entries, truncated = _bounded_sorted_entries(container, remaining)
        if truncated:
            return
        remaining -= len(entries)
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    yield from emit(Path(entry.path))
            except OSError:
                continue
        if remaining <= 0:
            return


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
        max_entries: int = CONFIG_SCAN_MAX_ENTRIES,
    ) -> None:
        self._roots = (
            tuple(Path(path) for path in roots)
            if roots is not None
            else _current_user_config_roots()
        )
        self.max_depth = min(max(0, max_depth), CONFIG_SCAN_MAX_DEPTH)
        self.max_bytes = min(max(0, max_bytes), CONFIG_SCAN_MAX_BYTES)
        self.max_entries = min(max(0, max_entries), CONFIG_SCAN_MAX_ENTRIES)
        self.bytes_read = 0
        self.entries_seen = 0
        self.truncated = False

    def candidate_roots(self) -> Tuple[Path, ...]:
        candidates = []
        self.bytes_read = 0
        self.entries_seen = 0
        self.truncated = False
        if self.max_bytes == 0 or self.max_entries == 0:
            return ()
        for root in self._roots:
            for config_file in self._walk_files(root, 0):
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
                if self.bytes_read >= self.max_bytes:
                    return _unique_paths(candidates)
            if self.entries_seen >= self.max_entries:
                return _unique_paths(candidates)
        return _unique_paths(candidates)

    def _walk_files(self, directory: Path, depth: int) -> Iterator[Path]:
        if self.entries_seen >= self.max_entries:
            return
        remaining = self.max_entries - self.entries_seen
        entries, truncated = _bounded_sorted_entries(directory, remaining)
        if truncated:
            self.entries_seen += remaining
            self.truncated = True
            return
        self.entries_seen += len(entries)
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file(follow_symlinks=False):
                    yield Path(entry.path)
                elif entry.is_dir(follow_symlinks=False) and depth < self.max_depth:
                    yield from self._walk_files(Path(entry.path), depth + 1)
            except OSError:
                continue


def _current_user_config_roots() -> Tuple[Path, ...]:
    roots = []
    for variable in ("APPDATA", "LOCALAPPDATA"):
        value = os.environ.get(variable)
        if not value:
            continue
        base = Path(value) / "Tencent"
        roots.extend((base / "WeChat", base / "Weixin", base / "xwechat"))
    return _unique_paths(roots)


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
    """Read path-like values from known keys in HKEY_CURRENT_USER."""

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
        self._key_paths = tuple(
            self.DEFAULT_KEY_PATHS if key_paths is None else key_paths
        )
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
