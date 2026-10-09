"""Create and verify source-preserving database snapshots."""

import csv
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Optional, Sequence, Tuple

from .discovery import DiscoveryResult


MIB = 1024 * 1024
COPY_BUFFER_BYTES = MIB
RESERVE_BYTES = 64 * MIB
INCOMPLETE_NAME = "snapshot.incomplete"
MANIFEST_NAME = "snapshot.json"
_TARGET_PROCESS_NAMES = frozenset(("weixin.exe", "wechat.exe"))


class SnapshotError(RuntimeError):
    """A stable failure raised before a snapshot can be marked complete."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        required_bytes: Optional[int] = None,
        available_bytes: Optional[int] = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.required_bytes = required_bytes
        self.available_bytes = available_bytes
        message = code if not detail else "{}: {}".format(code, detail)
        super().__init__(message)


@dataclass(frozen=True)
class SnapshotResult:
    root: Path
    files: Sequence[Path]
    source_hashes: Mapping[str, str]

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", Path(self.root))
        object.__setattr__(self, "files", tuple(Path(item) for item in self.files))
        hashes = MappingProxyType(dict(self.source_hashes))
        object.__setattr__(self, "source_hashes", hashes)


class SnapshotService:
    """Copy discovered databases without modifying their source tree."""

    def __init__(
        self,
        process_names: Optional[Callable[[], Iterable[str]]] = None,
        disk_usage: Optional[Callable[[Path], object]] = None,
    ) -> None:
        self._process_names = process_names or _default_process_names
        self._disk_usage = disk_usage or shutil.disk_usage

    @staticmethod
    def enumerate_files(db_storage: Path) -> Tuple[Path, ...]:
        """Return database files and existing WAL/SHM companions in stable order."""

        root = Path(db_storage)
        if not root.is_dir():
            raise SnapshotError("DATABASE_STORAGE_NOT_FOUND", str(root))
        databases = sorted(
            (
                path
                for path in root.rglob("*")
                if path.is_file() and path.name.casefold().endswith(".db")
            ),
            key=lambda item: item.relative_to(root).as_posix().casefold(),
        )
        selected = []
        for database in databases:
            selected.append(database)
            for suffix in ("-wal", "-shm"):
                companion = database.with_name(database.name + suffix)
                if companion.is_file():
                    selected.append(companion)
        return tuple(
            sorted(
                selected,
                key=lambda item: item.relative_to(root).as_posix(),
            )
        )

    @classmethod
    def estimate_required_bytes(cls, db_storage: Path) -> int:
        total = sum(path.stat().st_size for path in cls.enumerate_files(db_storage))
        return total + (total + 9) // 10 + RESERVE_BYTES

    def create(
        self,
        discovery: DiscoveryResult,
        destination: Path,
        cancel: Event,
        *,
        allow_wechat_running: bool = False,
    ) -> SnapshotResult:
        source_root = Path(discovery.db_storage).resolve()
        destination_root = Path(destination).resolve()
        self._check_cancelled(cancel)
        self._validate_destination(source_root, destination_root)
        reused = self._load_valid_snapshot(destination_root, source_root, cancel)
        if reused is not None:
            return reused
        if not allow_wechat_running:
            self._ensure_wechat_exited()
        sources = self.enumerate_files(source_root)
        if not sources:
            raise SnapshotError("NO_DATABASES", str(source_root))
        total = sum(path.stat().st_size for path in sources)
        required = total + (total + 9) // 10 + RESERVE_BYTES
        available = _free_bytes(self._disk_usage(_existing_ancestor(destination_root)))
        if available < required:
            raise SnapshotError(
                "INSUFFICIENT_SPACE",
                "required={}, available={}".format(required, available),
                required_bytes=required,
                available_bytes=available,
            )
        self._check_cancelled(cancel)
        destination_root.mkdir(parents=True, exist_ok=True)
        marker = destination_root / INCOMPLETE_NAME
        manifest_path = destination_root / MANIFEST_NAME
        if manifest_path.exists():
            os.replace(str(manifest_path), str(marker))
        self._write_state(marker, {"state": "incomplete"})
        hashes = {}
        copied = []
        entries = []
        for source_path in sources:
            self._check_cancelled(cancel)
            relative = source_path.relative_to(source_root).as_posix()
            target_path = _safe_snapshot_path(destination_root, relative)
            target_path.parent.mkdir(parents=True, exist_ok=True)
            digest = self._copy_and_hash(source_path, target_path, cancel)
            hashes[relative] = digest
            copied.append(target_path)
            entries.append(
                {
                    "path": relative,
                    "sha256": digest,
                    "size": target_path.stat().st_size,
                }
            )
        self._check_cancelled(cancel)
        if not allow_wechat_running:
            self._ensure_wechat_exited()
        self._verify_sources_unchanged(source_root, sources, hashes, cancel)
        complete = {
            "state": "complete",
            "source": str(source_root),
            "files": entries,
        }
        self._write_state(marker, complete)
        os.replace(str(marker), str(manifest_path))
        return SnapshotResult(destination_root, tuple(copied), hashes)

    @staticmethod
    def verify_snapshot_files(result: SnapshotResult) -> bool:
        """Verify a sealed snapshot without consulting its live source tree."""

        root = Path(result.root).resolve()
        try:
            observed = {}
            for relative, expected in result.source_hashes.items():
                target = _safe_snapshot_path(root, relative)
                if not target.is_file():
                    return False
                observed[relative] = _sha256_file(target)
            return observed == dict(result.source_hashes)
        except (OSError, RuntimeError, SnapshotError, ValueError):
            return False

    @staticmethod
    def verify_source_unchanged(result: SnapshotResult, source: Path) -> bool:
        source_root = Path(source)
        try:
            current_files = SnapshotService.enumerate_files(source_root)
            expected_hashes = dict(result.source_hashes)
            if {
                path.relative_to(source_root).as_posix() for path in current_files
            } != set(expected_hashes):
                return False
            before = _source_identities(current_files, Event())
            current_hashes = {
                path.relative_to(source_root).as_posix(): _sha256_file(path)
                for path in current_files
            }
            if not _source_paths_match(source_root, current_files):
                return False
            after = _source_identities(current_files, Event())
        except (OSError, SnapshotError):
            return False
        return before == after and current_hashes == expected_hashes

    def _copy_and_hash(
        self, source_path: Path, target_path: Path, cancel: Event
    ) -> str:
        before = source_path.stat()
        digest = hashlib.sha256()
        with source_path.open("rb") as source_stream:
            with target_path.open("wb") as target_stream:
                while True:
                    self._check_cancelled(cancel)
                    chunk = source_stream.read(COPY_BUFFER_BYTES)
                    if not chunk:
                        break
                    digest.update(chunk)
                    target_stream.write(chunk)
                target_stream.flush()
                os.fsync(target_stream.fileno())
        self._check_cancelled(cancel)
        after = source_path.stat()
        if _file_identity(before) != _file_identity(after):
            raise SnapshotError("SOURCE_CHANGED", str(source_path))
        source_digest = digest.hexdigest()
        if _sha256_file(source_path, cancel) != source_digest:
            raise SnapshotError("SOURCE_CHANGED", str(source_path))
        if _file_identity(before) != _file_identity(source_path.stat()):
            raise SnapshotError("SOURCE_CHANGED", str(source_path))
        if _sha256_file(target_path, cancel) != source_digest:
            raise SnapshotError("HASH_MISMATCH", str(source_path))
        return source_digest

    def _ensure_wechat_exited(self) -> None:
        if self.wechat_running():
            raise SnapshotError("WECHAT_RUNNING")

    def wechat_running(self) -> bool:
        """Use the same complete process-name gate as snapshot creation."""

        try:
            running = {
                Path(str(name)).name.casefold() for name in self._process_names()
            }
        except SnapshotError:
            raise
        except Exception as error:
            raise SnapshotError("PROCESS_CHECK_FAILED", str(error)) from error
        return bool(running & _TARGET_PROCESS_NAMES)

    def _verify_sources_unchanged(
        self,
        source_root: Path,
        sources: Sequence[Path],
        copy_hashes: Mapping[str, str],
        cancel: Event,
    ) -> None:
        self._check_cancelled(cancel)
        if not _source_paths_match(source_root, sources):
            raise SnapshotError("SOURCE_CHANGED", str(source_root))
        before = _source_identities(sources, cancel)
        for source_path in sources:
            self._check_cancelled(cancel)
            relative = source_path.relative_to(source_root).as_posix()
            if _sha256_file(source_path, cancel) != copy_hashes[relative]:
                raise SnapshotError("SOURCE_CHANGED", str(source_path))
            self._check_cancelled(cancel)
        if not _source_paths_match(source_root, sources):
            raise SnapshotError("SOURCE_CHANGED", str(source_root))
        if before != _source_identities(sources, cancel):
            raise SnapshotError("SOURCE_CHANGED", str(source_root))
        self._check_cancelled(cancel)

    def _load_valid_snapshot(
        self, destination: Path, source: Path, cancel: Event
    ) -> Optional[SnapshotResult]:
        manifest_path = destination / MANIFEST_NAME
        if not manifest_path.is_file():
            return None
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("state") != "complete":
                return None
            if _normalized_path(manifest.get("source", "")) != _normalized_path(source):
                return None
            entries = manifest.get("files")
            if not isinstance(entries, list) or not entries:
                return None
            copied = []
            hashes = {}
            for entry in entries:
                relative = entry["path"]
                digest = entry["sha256"]
                size = entry["size"]
                if not isinstance(relative, str) or not isinstance(digest, str):
                    return None
                if relative in hashes or len(digest) != 64:
                    return None
                target = _safe_snapshot_path(destination, relative)
                if (
                    target.stat().st_size != size
                    or _sha256_file(target, cancel) != digest
                ):
                    return None
                hashes[relative] = digest
                copied.append(target)
            if tuple(hashes) != tuple(sorted(hashes)):
                return None
            self._check_cancelled(cancel)
            if not _source_paths_match(source, tuple(source / path for path in hashes)):
                return None
            return SnapshotResult(destination, tuple(copied), hashes)
        except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
            return None

    @staticmethod
    def _validate_destination(source: Path, destination: Path) -> None:
        try:
            destination.relative_to(source)
        except ValueError:
            return
        raise SnapshotError("INVALID_DESTINATION", str(destination))

    @staticmethod
    def _check_cancelled(cancel: Event) -> None:
        if cancel.is_set():
            raise SnapshotError("CANCELLED")

    @staticmethod
    def _write_state(path: Path, payload: object) -> None:
        temporary = path.with_name(path.name + ".tmp")
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        with temporary.open("wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(str(temporary), str(path))


def _sha256_file(path: Path, cancel: Optional[Event] = None) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            if cancel is not None and cancel.is_set():
                raise SnapshotError("CANCELLED")
            chunk = stream.read(COPY_BUFFER_BYTES)
            if not chunk:
                return digest.hexdigest()
            digest.update(chunk)


def _safe_snapshot_path(root: Path, relative: str) -> Path:
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise ValueError("unsafe snapshot path")
    target = root / relative_path
    if target.is_symlink():
        raise ValueError("unsafe snapshot path")
    resolved_parent = target.parent.resolve()
    try:
        resolved_parent.relative_to(root.resolve())
    except ValueError as error:
        raise ValueError("unsafe snapshot path") from error
    return target


def _normalized_path(path: object) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _existing_ancestor(path: Path) -> Path:
    candidate = path
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return candidate


def _free_bytes(usage: object) -> int:
    try:
        return int(getattr(usage, "free"))
    except (AttributeError, TypeError):
        return int(usage[2])  # type: ignore[index]


def _file_identity(stat_result: os.stat_result) -> tuple:
    return (
        getattr(stat_result, "st_dev", None), getattr(stat_result, "st_ino", None),
        stat_result.st_size,
        stat_result.st_mtime_ns, stat_result.st_ctime_ns,
    )


def _source_paths_match(root: Path, expected: Sequence[Path]) -> bool:
    try:
        return tuple(expected) == SnapshotService.enumerate_files(root)
    except (OSError, SnapshotError):
        return False


def _source_identities(paths: Sequence[Path], cancel: Event) -> tuple:
    identities = []
    for path in paths:
        if cancel.is_set():
            raise SnapshotError("CANCELLED")
        try:
            resolved = path.resolve(strict=True)
            state = resolved.stat()
            identities.append((str(resolved),) + _file_identity(state))
        except (OSError, RuntimeError) as error:
            raise SnapshotError("SOURCE_CHANGED", str(path)) from error
    return tuple(identities)


def _default_process_names() -> Tuple[str, ...]:
    if os.name != "nt":
        return ()
    try:
        completed = subprocess.run(
            ("tasklist.exe", "/FO", "CSV", "/NH"),
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        raise SnapshotError("PROCESS_CHECK_FAILED") from None
    except OSError:
        return _toolhelp_process_names()
    if completed.returncode != 0:
        return _toolhelp_process_names()
    return tuple(row[0] for row in csv.reader(completed.stdout.splitlines()) if row)


def _toolhelp_process_names() -> Tuple[str, ...]:
    """Read process names without tasklist when the command is unavailable."""

    from .discovery_windows import (
        PROCESSENTRY32W, TH32CS_SNAPPROCESS, _configure_kernel32,
        _is_valid_handle,
    )

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _configure_kernel32(kernel32)
        handle = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not _is_valid_handle(handle):
            raise SnapshotError("PROCESS_CHECK_FAILED")
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            if not kernel32.Process32FirstW(handle, ctypes.byref(entry)):
                raise SnapshotError("PROCESS_CHECK_FAILED")
            names = []
            while True:
                names.append(entry.szExeFile)
                if not kernel32.Process32NextW(handle, ctypes.byref(entry)):
                    break
            return tuple(names)
        finally:
            kernel32.CloseHandle(handle)
    except SnapshotError:
        raise
    except (OSError, AttributeError, TypeError, ValueError):
        raise SnapshotError("PROCESS_CHECK_FAILED") from None
