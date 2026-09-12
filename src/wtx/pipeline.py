"""Restartable, bounded-memory normalization of parsed message records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from contextlib import closing, contextmanager
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import time
from typing import Callable, Iterable, Iterator, Mapping, Sequence
import unicodedata

from .domain import ConversationType, MessageRecord


CHECKPOINT_VERSION = 1
INDEX_SCHEMA_VERSION = 1
TRANSACTION_RECORDS = 5_000
_INDEX_NAME = "normalized.sqlite3"
_CHECKPOINT_NAME = "checkpoint.json"
_LOCK_NAME = ".pipeline.lock"
_ALLOWED_PARTIAL_NAMES = frozenset(
    {
        "messages.csv.partial",
        "messages.json.partial",
        "messages.html.partial",
        "manifest.json.partial",
    }
)
_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class PipelinePhase(str, Enum):
    DISCOVERED = "DISCOVERED"
    ACCESS_READY = "ACCESS_READY"
    SNAPSHOT_READY = "SNAPSHOT_READY"
    DECODED = "DECODED"
    PARSED = "PARSED"
    EXPORTED = "EXPORTED"
    VERIFIED = "VERIFIED"


_PHASES = tuple(PipelinePhase)
_PHASE_NUMBER = {phase: number for number, phase in enumerate(_PHASES)}


class PipelineError(RuntimeError):
    """Base error for restartable pipeline state."""


class CheckpointError(PipelineError):
    """A checkpoint or its normalized index failed validation."""


class InvalidPhaseTransition(PipelineError):
    """The requested state transition is not the next forward phase."""


class PipelineCancelled(PipelineError):
    """Normalization was cancelled at a transaction-safe boundary."""


class PipelineCleanupError(PipelineError):
    """One or more pipeline-owned resources remain after cleanup."""

    def __init__(self, failures: Sequence[str]):
        super().__init__("pipeline cleanup incomplete")
        self.cleanup_failures = tuple(failures)


@dataclass(frozen=True)
class InputIdentity:
    """Versioned, hashed identity of all inputs that affect normalized rows."""

    application_version: str
    adapter_version: str
    snapshot_hashes: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if not self.application_version or not self.adapter_version:
            raise ValueError("input versions must be nonempty")
        normalized: list[tuple[str, str]] = []
        seen: set[str] = set()
        for relative_path, digest in self.snapshot_hashes:
            path = Path(relative_path)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("snapshot path must be relative")
            name = path.as_posix()
            if name in seen:
                raise ValueError("snapshot paths must be unique")
            lowered = digest.casefold()
            if len(lowered) != 64 or any(c not in "0123456789abcdef" for c in lowered):
                raise ValueError("snapshot hash must be SHA-256")
            seen.add(name)
            normalized.append((name, lowered))
        object.__setattr__(self, "snapshot_hashes", tuple(sorted(normalized)))

    def as_dict(self) -> dict[str, object]:
        return {
            "application_version": self.application_version,
            "adapter_version": self.adapter_version,
            "snapshot_hashes": [
                {"path": path, "sha256": digest}
                for path, digest in self.snapshot_hashes
            ],
        }

    def digest(self) -> str:
        encoded = json.dumps(
            self.as_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class _Checkpoint:
    phase: PipelinePhase
    index_sha256: str | None = None
    index_record_count: int | None = None


def _is_reparse(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & 0x400
    )


def _owned_path(root: Path, value: Path | str) -> Path:
    supplied = Path(value)
    if ".." in supplied.parts:
        raise ValueError("owned output path must not traverse working root")
    candidate = supplied if supplied.is_absolute() else root / supplied
    absolute = Path(os.path.abspath(candidate))
    try:
        if os.path.commonpath((str(root), str(absolute))) != str(root):
            raise ValueError("owned output path must be inside working root")
        relative = absolute.relative_to(root)
    except (ValueError, OSError) as error:
        raise ValueError("owned output path must be inside working root") from error
    if not relative.parts or absolute.name not in _ALLOWED_PARTIAL_NAMES:
        raise ValueError("owned output is not an approved partial export")
    current = root
    for component in relative.parts:
        current = current / component
        if _is_reparse(current):
            raise ValueError("owned output path contains symbolic link or reparse point")
    if absolute.exists() and not absolute.is_file():
        raise ValueError("owned output must be a regular file")
    return absolute


def _stat_identity(info: os.stat_result) -> tuple[int | None, int | None]:
    return getattr(info, "st_dev", None), getattr(info, "st_ino", None)


def _verified_pipeline_file(
    path: Path,
) -> tuple[bool, tuple[int | None, int | None] | None]:
    """Return existence and verified regular single-link identity."""

    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return False, None
    except OSError:
        return True, None
    if (
        not stat.S_ISREG(before.st_mode)
        or getattr(before, "st_nlink", 0) != 1
        or bool(getattr(before, "st_file_attributes", 0) & 0x400)
    ):
        return True, None

    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOINHERIT", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return True, None
    opened: os.stat_result | None = None
    after: os.stat_result | None = None
    try:
        opened = os.fstat(descriptor)
        after = os.lstat(path)
    except OSError:
        pass
    try:
        os.close(descriptor)
    except OSError:
        return True, None
    if opened is None or after is None:
        return True, None
    identity = _stat_identity(opened)
    if (
        not stat.S_ISREG(opened.st_mode)
        or not stat.S_ISREG(after.st_mode)
        or getattr(opened, "st_nlink", 0) != 1
        or getattr(after, "st_nlink", 0) != 1
        or bool(getattr(after, "st_file_attributes", 0) & 0x400)
        or identity != _stat_identity(before)
        or identity != _stat_identity(after)
    ):
        return True, None
    return True, identity


class _WindowsFileTime(ctypes.Structure):
    _fields_ = (("low", ctypes.c_uint32), ("high", ctypes.c_uint32))


class _WindowsHandleInformation(ctypes.Structure):
    _fields_ = (
        ("attributes", ctypes.c_uint32),
        ("creation_time", _WindowsFileTime),
        ("last_access_time", _WindowsFileTime),
        ("last_write_time", _WindowsFileTime),
        ("volume_serial", ctypes.c_uint32),
        ("file_size_high", ctypes.c_uint32),
        ("file_size_low", ctypes.c_uint32),
        ("number_of_links", ctypes.c_uint32),
        ("file_index_high", ctypes.c_uint32),
        ("file_index_low", ctypes.c_uint32),
    )


class _WindowsDispositionInformation(ctypes.Structure):
    _fields_ = (("delete_file", ctypes.c_int),)


class _WindowsDispositionInformationEx(ctypes.Structure):
    _fields_ = (("flags", ctypes.c_uint32),)


def _windows_handle_identity(
    information: _WindowsHandleInformation,
) -> tuple[int, int]:
    return information.volume_serial, (
        information.file_index_high << 32
    ) | information.file_index_low


def _windows_delete_pipeline_file(
    path: Path,
    expected_identity: tuple[int | None, int | None] | None,
    race_hook: Callable[[], None] | None,
) -> str | None:
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return path.name
    before_identity = _stat_identity(before)
    if (
        not stat.S_ISREG(before.st_mode)
        or getattr(before, "st_nlink", 0) != 1
        or bool(getattr(before, "st_file_attributes", 0) & 0x400)
        or (
            expected_identity is not None
            and before_identity != expected_identity
        )
    ):
        return path.name

    delete_access = 0x00010000
    read_attributes = 0x00000080
    share_all = 0x1 | 0x2 | 0x4
    open_existing = 3
    open_reparse_point = 0x00200000
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = (
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        )
        create_file.restype = ctypes.c_void_p
        get_information = kernel32.GetFileInformationByHandle
        get_information.argtypes = (
            ctypes.c_void_p,
            ctypes.POINTER(_WindowsHandleInformation),
        )
        get_information.restype = ctypes.c_int
        set_information = kernel32.SetFileInformationByHandle
        set_information.argtypes = (
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        )
        set_information.restype = ctypes.c_int
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (ctypes.c_void_p,)
        close_handle.restype = ctypes.c_int
        handle = create_file(
            str(path),
            delete_access | read_attributes,
            share_all,
            None,
            open_existing,
            open_reparse_point,
            None,
        )
    except BaseException:
        return path.name
    if handle in (None, ctypes.c_void_p(-1).value):
        return path.name

    marked = False
    closed = False
    handle_identity: tuple[int, int] | None = None
    try:
        information = _WindowsHandleInformation()
        if not get_information(handle, ctypes.byref(information)):
            return path.name
        handle_identity = _windows_handle_identity(information)
        if (
            information.attributes & (0x10 | 0x400)
            or information.number_of_links != 1
            or handle_identity != before_identity
            or (
                expected_identity is not None
                and handle_identity != expected_identity
            )
        ):
            return path.name
        if race_hook is not None:
            race_hook()

        disposition_ex = _WindowsDispositionInformationEx(0x1 | 0x2 | 0x10)
        marked = bool(
            set_information(
                handle,
                21,  # FileDispositionInfoEx
                ctypes.byref(disposition_ex),
                ctypes.sizeof(disposition_ex),
            )
        )
        if not marked:
            # Legacy disposition cannot safely clear a read-only attribute with
            # this DELETE|FILE_READ_ATTRIBUTES handle. Leave a named residue.
            if not information.attributes & 0x1:
                disposition = _WindowsDispositionInformation(1)
                marked = bool(
                    set_information(
                        handle,
                        4,  # FileDispositionInfo
                        ctypes.byref(disposition),
                        ctypes.sizeof(disposition),
                    )
                )
    except BaseException:
        return path.name
    finally:
        try:
            closed = bool(close_handle(handle))
        except BaseException:
            closed = False

    if not marked or not closed:
        return path.name
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return path.name
    return path.name


def _quarantine_delete_pipeline_file(
    path: Path,
    expected_identity: tuple[int | None, int | None] | None,
    race_hook: Callable[[], None] | None,
) -> str | None:
    exists, identity = _verified_pipeline_file(path)
    if not exists:
        return None
    if identity is None or (
        expected_identity is not None and identity != expected_identity
    ):
        return path.name
    quarantine = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.delete"
    )
    try:
        os.rename(path, quarantine)
    except OSError:
        return path.name
    moved, moved_identity = _verified_pipeline_file(quarantine)
    if race_hook is not None:
        race_hook()
    # POSIX has no portable pathname-free equivalent of Windows disposition by
    # handle. Keep even a verified object quarantined: deleting its name after
    # closing the verification fd would recreate the same TOCTOU window.
    if not moved or moved_identity != identity:
        return quarantine.name
    return quarantine.name


def _delete_pipeline_file(
    path: Path,
    expected_identity: tuple[int | None, int | None] | None = None,
    race_hook: Callable[[], None] | None = None,
) -> str | None:
    """Delete only the object verified by identity, never a path replacement."""

    if os.name == "nt":
        return _windows_delete_pipeline_file(path, expected_identity, race_hook)
    return _quarantine_delete_pipeline_file(path, expected_identity, race_hook)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_file(path: Path) -> None:
    # Windows' CRT rejects fsync on a read-only descriptor.
    with path.open("r+b") as target:
        os.fsync(target.fileno())


def _fsync_directory(directory: Path) -> None:
    descriptor = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _windows_move_file_ex(
    source: Path, destination: Path, kernel32: object | None = None
) -> None:
    """Atomically replace with write-through durability on Windows."""

    if kernel32 is None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        move = kernel32.MoveFileExW
        move.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32)
        move.restype = ctypes.c_int
    else:
        move = kernel32.MoveFileExW
    flags = 0x1 | 0x8  # MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    if not move(str(source), str(destination), flags):
        code = ctypes.get_last_error()
        raise PipelineError(f"atomic replace failed (WIN32_{code})")


def _atomic_replace(source: Path, destination: Path) -> None:
    try:
        if os.name == "nt":
            _windows_move_file_ex(source, destination)
        else:
            os.replace(source, destination)
            _fsync_directory(destination.parent)
    except PipelineError:
        raise
    except OSError as error:
        raise PipelineError("atomic replace failed") from error


def _lock_identity(info: os.stat_result) -> tuple[int | None, int | None]:
    return _stat_identity(info)


def _lock_path_stat(
    lock_path: Path, *, missing_ok: bool = False
) -> os.stat_result | None:
    try:
        info = os.lstat(lock_path)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise PipelineError("pipeline lock inspection failed") from None
    except OSError:
        raise PipelineError("pipeline lock inspection failed") from None
    if not stat.S_ISREG(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & 0x400
    ):
        raise PipelineError("pipeline lock identity invalid")
    return info


def _validate_open_lock(
    lock_path: Path,
    descriptor: int,
    before: os.stat_result | None,
) -> None:
    try:
        opened = os.fstat(descriptor)
        after = _lock_path_stat(lock_path)
    except PipelineError:
        raise
    except OSError:
        raise PipelineError("pipeline lock identity inspection failed") from None
    if (
        not stat.S_ISREG(opened.st_mode)
        or getattr(opened, "st_nlink", 0) != 1
        or after is None
        or getattr(after, "st_nlink", 0) != 1
        or _lock_identity(opened) != _lock_identity(after)
        or (before is not None and _lock_identity(opened) != _lock_identity(before))
    ):
        raise PipelineError("pipeline lock identity invalid")


def _open_publication_lock(lock_path: Path) -> int:
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    before = _lock_path_stat(lock_path, missing_ok=True)

    if before is None:
        try:
            descriptor = os.open(
                lock_path,
                flags | nofollow | os.O_CREAT | os.O_EXCL,
                stat.S_IREAD | stat.S_IWRITE,
            )
            created = True
        except FileExistsError:
            before = _lock_path_stat(lock_path)
            try:
                descriptor = os.open(lock_path, flags | nofollow)
            except OSError:
                raise PipelineError("pipeline lock open failed") from None
            created = False
        except OSError:
            raise PipelineError("pipeline lock open failed") from None
    else:
        try:
            descriptor = os.open(lock_path, flags | nofollow)
        except OSError:
            raise PipelineError("pipeline lock open failed") from None
        created = False

    try:
        _validate_open_lock(lock_path, descriptor, before)
        if created:
            try:
                os.lseek(descriptor, 0, os.SEEK_SET)
                if os.write(descriptor, b"\0") != 1:
                    raise OSError("short lock initialization")
                os.fsync(descriptor)
            except OSError:
                raise PipelineError("pipeline lock initialization failed") from None
            _validate_open_lock(lock_path, descriptor, None)
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
        except OSError:
            raise PipelineError("pipeline lock initialization failed") from None
        return descriptor
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


@contextmanager
def _publication_lock(
    root: Path, cancel_requested: Callable[[], bool] | None = None
) -> Iterator[None]:
    cancelled = cancel_requested or (lambda: False)
    lock_path = root / _LOCK_NAME
    try:
        reparse = _is_reparse(lock_path)
    except OSError as error:
        raise PipelineError("pipeline lock inspection failed") from error
    if reparse:
        raise PipelineError("pipeline lock is a reparse point")
    key = os.path.normcase(str(root))
    with _THREAD_LOCKS_GUARD:
        thread_lock = _THREAD_LOCKS.setdefault(key, threading.Lock())
    thread_acquired = False
    try:
        if cancelled():
            raise PipelineCancelled("pipeline lock wait cancelled")
        while not thread_lock.acquire(timeout=0.05):
            if cancelled():
                raise PipelineCancelled("pipeline lock wait cancelled")
        thread_acquired = True
        if cancelled():
            raise PipelineCancelled("pipeline lock wait cancelled")
        try:
            descriptor = _open_publication_lock(lock_path)
        except PipelineError:
            raise
        acquired = False
        try:
            if os.name == "nt":
                import msvcrt

                while True:
                    try:
                        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as error:
                        if error.errno not in (errno.EACCES, errno.EAGAIN):
                            raise PipelineError(
                                "pipeline lock acquisition failed"
                            ) from error
                        if cancelled():
                            raise PipelineCancelled("pipeline lock wait cancelled")
                        try:
                            time.sleep(0.05)
                        except OSError as sleep_error:
                            raise PipelineError(
                                "pipeline lock wait failed"
                            ) from sleep_error
            else:
                import fcntl

                while True:
                    try:
                        fcntl.flock(
                            descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB
                        )
                        break
                    except OSError as error:
                        if error.errno not in (errno.EACCES, errno.EAGAIN):
                            raise PipelineError(
                                "pipeline lock acquisition failed"
                            ) from error
                        if cancelled():
                            raise PipelineCancelled("pipeline lock wait cancelled")
                        try:
                            time.sleep(0.05)
                        except OSError as sleep_error:
                            raise PipelineError(
                                "pipeline lock wait failed"
                            ) from sleep_error
            acquired = True
            _validate_open_lock(lock_path, descriptor, None)
            if cancelled():
                raise PipelineCancelled("pipeline lock wait cancelled")
            yield
        finally:
            if acquired:
                try:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    if os.name == "nt":
                        import msvcrt

                        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(descriptor)
            except OSError:
                pass
    finally:
        if thread_acquired:
            thread_lock.release()


def _atomic_json(path: Path, value: Mapping[str, object]) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as target:
            json.dump(
                value,
                target,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        _atomic_replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


def _canonical_text(value: str) -> str:
    return unicodedata.normalize("NFC", value.replace("\r\n", "\n"))


def _canonical_datetime(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def _canonical_instant(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _sortable_microseconds(value: datetime) -> int:
    delta = value.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (
        delta.days * 86_400_000_000
        + delta.seconds * 1_000_000
        + delta.microseconds
    )


def _fingerprint(record: MessageRecord) -> str:
    fields = (
        record.conversation_id,
        record.conversation_name,
        record.conversation_type.value,
        record.sender_id,
        record.sender_name,
        _canonical_instant(record.sent_at),
        record.content,
        record.message_id,
    )
    digest = hashlib.sha256(b"wtx-empty-message-id-v1\0")
    for value in fields:
        encoded = _canonical_text(value).encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest()


def message_key(record: MessageRecord) -> str:
    """Return an exact ID key, or a deterministic canonical fallback key."""

    if record.message_id:
        return "id:" + record.message_id
    return "fp:" + _fingerprint(record)


_CREATE_SCHEMA = f"""
CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE messages (
    message_key TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    conversation_name TEXT NOT NULL,
    conversation_type TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    sent_at INTEGER NOT NULL,
    sent_at_iso TEXT NOT NULL,
    content TEXT NOT NULL,
    message_id TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX messages_sort
    ON messages(sent_at, message_id, conversation_id);
"""


_INSERT_MESSAGE = """
INSERT OR IGNORE INTO messages(
    message_key, conversation_id, conversation_name, conversation_type,
    sender_id, sender_name, sent_at, sent_at_iso, content, message_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_EXPECTED_COLUMNS = {
    "metadata": (
        (0, "key", "TEXT", 1, None, 1),
        (1, "value", "TEXT", 1, None, 0),
    ),
    "messages": tuple(
        (number, name, kind, 1, None, 1 if number == 0 else 0)
        for number, (name, kind) in enumerate(
            (
                ("message_key", "TEXT"),
                ("conversation_id", "TEXT"),
                ("conversation_name", "TEXT"),
                ("conversation_type", "TEXT"),
                ("sender_id", "TEXT"),
                ("sender_name", "TEXT"),
                ("sent_at", "INTEGER"),
                ("sent_at_iso", "TEXT"),
                ("content", "TEXT"),
                ("message_id", "TEXT"),
            )
        )
    ),
}


def _normalized_sql(value: str) -> str:
    return (
        " ".join(value.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .casefold()
    )


_EXPECTED_OBJECT_SQL = {
    "metadata": _normalized_sql(
        "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID"
    ),
    "messages": _normalized_sql(
        """CREATE TABLE messages (
        message_key TEXT PRIMARY KEY, conversation_id TEXT NOT NULL,
        conversation_name TEXT NOT NULL, conversation_type TEXT NOT NULL,
        sender_id TEXT NOT NULL, sender_name TEXT NOT NULL,
        sent_at INTEGER NOT NULL, sent_at_iso TEXT NOT NULL,
        content TEXT NOT NULL, message_id TEXT NOT NULL) WITHOUT ROWID"""
    ),
    "messages_sort": _normalized_sql(
        "CREATE INDEX messages_sort ON messages(sent_at, message_id, conversation_id)"
    ),
}


class NormalizedIndex:
    """A streaming, read-only view over the normalized SQLite index."""

    def __init__(
        self, path: Path, connection: sqlite3.Connection, committed_batches: int = 0
    ) -> None:
        self.path = path
        self.connection = connection
        self.committed_batches = committed_batches

    @property
    def count(self) -> int:
        row = self.connection.execute("SELECT COUNT(*) FROM messages").fetchone()
        return int(row[0])

    def iter_messages(self, batch_size: int = 1_000) -> Iterator[MessageRecord]:
        if batch_size <= 0:
            raise ValueError("batch_size must be positive")
        cursor = self.connection.execute(
            """
            SELECT conversation_id, conversation_name, conversation_type,
                   sender_id, sender_name, sent_at_iso, content, message_id
              FROM messages
             ORDER BY sent_at, message_id, conversation_id, message_key
            """
        )
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                yield MessageRecord(
                    conversation_id=row[0],
                    conversation_name=row[1],
                    conversation_type=ConversationType(row[2]),
                    sender_id=row[3],
                    sender_name=row[4],
                    sent_at=datetime.fromisoformat(row[5]),
                    content=row[6],
                    message_id=row[7],
                )

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "NormalizedIndex":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _open_readonly(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)


def _validate_index(
    path: Path, expected_digest: str, expected_sha256: str, expected_count: int
) -> sqlite3.Connection:
    if not path.is_file() or _sha256_file(path) != expected_sha256:
        raise CheckpointError("normalized index hash mismatch")
    connection: sqlite3.Connection | None = None
    try:
        connection = _open_readonly(path)
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity != ("ok",):
            raise CheckpointError("normalized index integrity check failed")
        objects = {
            row[0]: _normalized_sql(row[1])
            for row in connection.execute(
                """SELECT name, sql FROM sqlite_master
                   WHERE name NOT LIKE 'sqlite_%' AND type IN ('table', 'index')"""
            )
        }
        if objects != _EXPECTED_OBJECT_SQL:
            raise CheckpointError("normalized index schema objects mismatch")
        for table, expected in _EXPECTED_COLUMNS.items():
            actual = tuple(connection.execute(f"PRAGMA table_info('{table}')"))
            if actual != expected:
                raise CheckpointError("normalized index schema columns mismatch")
        metadata_indexes = tuple(connection.execute("PRAGMA index_list('metadata')"))
        if metadata_indexes != ((0, "sqlite_autoindex_metadata_1", 1, "pk", 0),):
            raise CheckpointError("normalized index schema metadata key mismatch")
        message_indexes = {
            row[1]: (row[2], row[3], row[4])
            for row in connection.execute("PRAGMA index_list('messages')")
        }
        if message_indexes != {
            "messages_sort": (0, "c", 0),
            "sqlite_autoindex_messages_1": (1, "pk", 0),
        }:
            raise CheckpointError("normalized index sort index mismatch")
        sort_xinfo = tuple(
            (row[2], row[3], row[4], row[5])
            for row in connection.execute("PRAGMA index_xinfo('messages_sort')")
        )
        if sort_xinfo != (
            ("sent_at", 0, "BINARY", 1),
            ("message_id", 0, "BINARY", 1),
            ("conversation_id", 0, "BINARY", 1),
            ("message_key", 0, "BINARY", 0),
        ):
            raise CheckpointError("normalized index sort definition mismatch")
        metadata = dict(connection.execute("SELECT key, value FROM metadata"))
        if metadata != {
            "schema_version": str(INDEX_SCHEMA_VERSION),
            "input_identity_digest": expected_digest,
        }:
            raise CheckpointError("normalized index input identity mismatch")
        count = int(connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
        if count != expected_count:
            raise CheckpointError("normalized index record count mismatch")
        return connection
    except (OSError, sqlite3.Error, ValueError) as error:
        if connection is not None:
            try:
                connection.close()
            except BaseException:
                pass
        raise CheckpointError("normalized index validation failed") from error
    except BaseException:
        if connection is not None:
            try:
                connection.close()
            except BaseException:
                pass
        raise


class MessagePipeline:
    """Persist phases and normalize a message iterator without materializing it."""

    def __init__(self, working_root: Path | str, input_identity: InputIdentity) -> None:
        self.root = Path(working_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        if not self.root.is_dir():
            raise ValueError("working root must be a directory")
        self.input_identity = input_identity
        self.checkpoint_path = self.root / _CHECKPOINT_NAME
        self.index_path = self.root / _INDEX_NAME
        if self.checkpoint_path.is_symlink() or self.index_path.is_symlink():
            raise ValueError("pipeline files must not be symbolic links")
        self._checkpoint: _Checkpoint | None = None
        if self.checkpoint_path.exists():
            self._checkpoint = self._load_checkpoint()
            if self._checkpoint.index_sha256 is not None:
                connection = self._validated_connection(self._checkpoint)
                connection.close()

    @property
    def phase(self) -> PipelinePhase | None:
        return self._checkpoint.phase if self._checkpoint else None

    def verify_index(self) -> None:
        """Recheck the published index against this job's immutable checkpoint."""
        expected = self._checkpoint
        if expected is None or expected.index_sha256 is None:
            raise CheckpointError("normalized index is unavailable")
        try:
            def file_identity() -> tuple:
                info = self.index_path.stat()
                return (info.st_dev, info.st_ino, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns)
            before = file_identity()
            if self._load_checkpoint() != expected:
                raise CheckpointError("checkpoint changed during export")
            with closing(self._validated_connection(expected)):
                pass
            if (file_identity() != before
                    or _sha256_file(self.index_path) != expected.index_sha256
                    or self._load_checkpoint() != expected):
                raise CheckpointError("normalized index changed during export")
        except OSError:
            raise CheckpointError("normalized index inspection failed") from None

    def initialize(self) -> PipelinePhase:
        if self._checkpoint is None:
            self._write_checkpoint(_Checkpoint(PipelinePhase.DISCOVERED))
        return self._checkpoint.phase

    def advance(self, phase: PipelinePhase) -> None:
        if self._checkpoint is None:
            if phase is not PipelinePhase.DISCOVERED:
                raise InvalidPhaseTransition("pipeline must start at DISCOVERED")
            self.initialize()
            return
        current = _PHASE_NUMBER[self._checkpoint.phase]
        requested = _PHASE_NUMBER[phase]
        if requested != current + 1:
            raise InvalidPhaseTransition(
                f"phase must advance from {self._checkpoint.phase.value} "
                f"to {_PHASES[current + 1].value if current + 1 < len(_PHASES) else 'none'}"
            )
        self._write_checkpoint(
            _Checkpoint(
                phase,
                self._checkpoint.index_sha256,
                self._checkpoint.index_record_count,
            )
        )

    def normalize(
        self,
        records: Iterable[MessageRecord],
        *,
        cancel_requested: Callable[[], bool] | None = None,
        owned_partial_outputs: Sequence[Path | str] = (),
    ) -> NormalizedIndex:
        iterator = iter(records)
        try:
            result = self._normalize_iterator(
                iterator,
                cancel_requested=cancel_requested,
                owned_partial_outputs=owned_partial_outputs,
            )
        except BaseException as error:
            if not getattr(error, "_wtx_iterator_cleanup_attempted", False):
                close_failures = self._try_close_iterator(iterator)
                if close_failures:
                    self._attach_cleanup_diagnostics(error, close_failures)
            raise
        try:
            self._close_iterator(iterator, suppress=False)
        except BaseException:
            try:
                result.close()
            except BaseException:
                pass
            raise
        return result

    def _normalize_iterator(
        self,
        iterator: Iterator[MessageRecord],
        *,
        cancel_requested: Callable[[], bool] | None,
        owned_partial_outputs: Sequence[Path | str],
    ) -> NormalizedIndex:
        owned = tuple(_owned_path(self.root, path) for path in owned_partial_outputs)
        if self._checkpoint is None:
            raise InvalidPhaseTransition("pipeline has not been initialized")
        if _PHASE_NUMBER[self._checkpoint.phase] >= _PHASE_NUMBER[PipelinePhase.PARSED]:
            return NormalizedIndex(
                self.index_path, self._validated_connection(self._checkpoint)
            )
        if self._checkpoint.phase is not PipelinePhase.DECODED:
            raise InvalidPhaseTransition("normalization requires DECODED phase")

        cancelled = cancel_requested or (lambda: False)
        connection: sqlite3.Connection | None = None
        temporary_index: Path | None = None
        committed_batches = 0
        processed_in_batch = 0
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{self.index_path.name}.",
                suffix=".tmp",
                dir=self.root,
            )
            os.close(descriptor)
            temporary_index = Path(temporary_name)
            connection = sqlite3.connect(temporary_index, isolation_level=None)
            connection.execute("PRAGMA journal_mode=DELETE")
            connection.execute("PRAGMA synchronous=FULL")
            connection.executescript(_CREATE_SCHEMA)
            connection.executemany(
                "INSERT INTO metadata(key, value) VALUES (?, ?)",
                (
                    ("schema_version", str(INDEX_SCHEMA_VERSION)),
                    ("input_identity_digest", self.input_identity.digest()),
                ),
            )
            connection.execute("BEGIN IMMEDIATE")
            while True:
                if cancelled():
                    raise PipelineCancelled("normalization cancelled")
                try:
                    item = next(iterator)
                except StopIteration:
                    break
                connection.execute(
                    _INSERT_MESSAGE,
                    (
                        message_key(item),
                        item.conversation_id,
                        item.conversation_name,
                        item.conversation_type.value,
                        item.sender_id,
                        item.sender_name,
                        _sortable_microseconds(item.sent_at),
                        _canonical_datetime(item.sent_at),
                        item.content,
                        item.message_id,
                    ),
                )
                processed_in_batch += 1
                if processed_in_batch == TRANSACTION_RECORDS:
                    connection.execute("COMMIT")
                    committed_batches += 1
                    processed_in_batch = 0
                    connection.execute("BEGIN IMMEDIATE")
            if processed_in_batch:
                connection.execute("COMMIT")
                committed_batches += 1
            else:
                connection.execute("ROLLBACK")
            count = int(connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
            connection.close()
            connection = None
            _fsync_file(temporary_index)
            index_hash = _sha256_file(temporary_index)
            checkpoint = _Checkpoint(PipelinePhase.PARSED, index_hash, count)
            checked = _validate_index(
                temporary_index,
                self.input_identity.digest(),
                index_hash,
                count,
            )
            checked.close()

            with _publication_lock(self.root, cancelled):
                current = self._load_checkpoint()
                self._checkpoint = current
                if _PHASE_NUMBER[current.phase] >= _PHASE_NUMBER[PipelinePhase.PARSED]:
                    published = self._validated_connection(current)
                    cleanup_failures = self._remove_temporary_index(temporary_index)
                    temporary_index = None
                    if cleanup_failures:
                        try:
                            published.close()
                        except BaseException:
                            cleanup_failures += ("sqlite:close",)
                        raise PipelineCleanupError(cleanup_failures)
                    return NormalizedIndex(self.index_path, published)
                if current.phase is not PipelinePhase.DECODED:
                    raise CheckpointError("pipeline phase changed during normalization")
                if cancelled():
                    raise PipelineCancelled("normalization cancelled before publication")
                # Detach an older published identity before replacing its bytes.
                if current.index_sha256 is not None:
                    self._write_checkpoint(_Checkpoint(PipelinePhase.DECODED))
                _atomic_replace(temporary_index, self.index_path)
                temporary_index = None
                self._write_checkpoint(checkpoint)
                verified = self._validated_connection(checkpoint)
                return NormalizedIndex(self.index_path, verified, committed_batches)
        except BaseException as error:
            failures = self._cleanup_failed_build(
                connection, temporary_index, owned, iterator
            )
            try:
                setattr(error, "_wtx_iterator_cleanup_attempted", True)
            except BaseException:
                pass
            if failures:
                self._attach_cleanup_diagnostics(error, failures)
            raise

    @staticmethod
    def _close_iterator(iterator: Iterator[MessageRecord], *, suppress: bool) -> None:
        close = getattr(iterator, "close", None)
        if close is None:
            return
        try:
            close()
        except BaseException as error:
            if not suppress:
                raise PipelineError("message iterator close failed") from error

    @staticmethod
    def _try_close_iterator(iterator: Iterator[MessageRecord]) -> tuple[str, ...]:
        close = getattr(iterator, "close", None)
        if close is None:
            return ()
        try:
            close()
        except BaseException:
            return ("iterator:close",)
        return ()

    def _cleanup_failed_build(
        self,
        connection: sqlite3.Connection | None,
        temporary_index: Path | None,
        owned: Sequence[Path],
        iterator: Iterator[MessageRecord],
    ) -> tuple[str, ...]:
        failures: list[str] = []
        if connection is not None:
            try:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
            except BaseException:
                failures.append("sqlite:rollback")
            try:
                connection.close()
            except BaseException:
                failures.append("sqlite:close")
        failures.extend(self._try_close_iterator(iterator))
        try:
            failures.extend(self._remove_temporary_index(temporary_index))
        except BaseException:
            if temporary_index is not None:
                failures.extend(
                    (temporary_index.name, temporary_index.name + "-journal")
                )
        for path in owned:
            try:
                failures.extend(self._remove_owned((path,)))
            except BaseException:
                failures.append(path.name)
        return tuple(dict.fromkeys(failures))

    @staticmethod
    def _attach_cleanup_diagnostics(
        error: BaseException, failures: Sequence[str]
    ) -> None:
        prior = getattr(error, "cleanup_failures", ())
        public = tuple(dict.fromkeys((*prior, *failures)))
        try:
            setattr(error, "cleanup_failures", public)
        except BaseException:
            pass
        add_note = getattr(error, "add_note", None)
        if add_note is not None:
            try:
                add_note("pipeline cleanup incomplete: " + ", ".join(public))
            except BaseException:
                pass

    def _remove_temporary_index(self, path: Path | None) -> tuple[str, ...]:
        if path is None:
            return ()
        failures: list[str] = []
        for owned_path in (path, Path(str(path) + "-journal")):
            try:
                residue = _delete_pipeline_file(owned_path)
            except BaseException:
                residue = owned_path.name
            if residue is not None:
                failures.append(residue)
        return tuple(failures)

    def _remove_owned(self, paths: Sequence[Path]) -> tuple[str, ...]:
        failures: list[str] = []
        for path in paths:
            try:
                verified = _owned_path(self.root, path)
            except (OSError, ValueError):
                failures.append(path.name)
                continue
            try:
                residue = _delete_pipeline_file(verified)
            except BaseException:
                residue = path.name
            if residue is not None:
                failures.append(residue)
        return tuple(failures)

    def _checkpoint_document(self, checkpoint: _Checkpoint) -> dict[str, object]:
        value: dict[str, object] = {
            "checkpoint_version": CHECKPOINT_VERSION,
            "phase": checkpoint.phase.value,
            "input_identity": self.input_identity.as_dict(),
            "input_identity_digest": self.input_identity.digest(),
        }
        if checkpoint.index_sha256 is not None:
            value.update(
                {
                    "index_path": _INDEX_NAME,
                    "index_schema_version": INDEX_SCHEMA_VERSION,
                    "index_sha256": checkpoint.index_sha256,
                    "index_record_count": checkpoint.index_record_count,
                }
            )
        return value

    def _write_checkpoint(self, checkpoint: _Checkpoint) -> None:
        _atomic_json(self.checkpoint_path, self._checkpoint_document(checkpoint))
        self._checkpoint = checkpoint

    def _load_checkpoint(self) -> _Checkpoint:
        try:
            document = json.loads(self.checkpoint_path.read_text("utf-8"))
            if document.get("checkpoint_version") != CHECKPOINT_VERSION:
                raise CheckpointError("checkpoint version mismatch")
            if document.get("input_identity") != self.input_identity.as_dict():
                raise CheckpointError("checkpoint input identity mismatch")
            if document.get("input_identity_digest") != self.input_identity.digest():
                raise CheckpointError("checkpoint input identity digest mismatch")
            phase = PipelinePhase(document["phase"])
            index_hash = document.get("index_sha256")
            index_count = document.get("index_record_count")
            if index_hash is not None:
                if document.get("index_path") != _INDEX_NAME:
                    raise CheckpointError("checkpoint index path mismatch")
                if document.get("index_schema_version") != INDEX_SCHEMA_VERSION:
                    raise CheckpointError("checkpoint index schema mismatch")
                if (
                    not isinstance(index_hash, str)
                    or len(index_hash) != 64
                    or not isinstance(index_count, int)
                    or index_count < 0
                ):
                    raise CheckpointError("checkpoint index identity is invalid")
            elif _PHASE_NUMBER[phase] >= _PHASE_NUMBER[PipelinePhase.PARSED]:
                raise CheckpointError("parsed checkpoint has no index identity")
            return _Checkpoint(phase, index_hash, index_count)
        except CheckpointError:
            raise
        except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as error:
            raise CheckpointError("checkpoint is invalid") from error

    def _validated_connection(self, checkpoint: _Checkpoint) -> sqlite3.Connection:
        if checkpoint.index_sha256 is None or checkpoint.index_record_count is None:
            raise CheckpointError("checkpoint has no normalized index identity")
        return _validate_index(
            self.index_path,
            self.input_identity.digest(),
            checkpoint.index_sha256,
            checkpoint.index_record_count,
        )
