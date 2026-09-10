"""Restartable, bounded-memory normalization of parsed message records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Callable, Iterable, Iterator, Mapping, Sequence
import unicodedata

from .domain import ConversationType, MessageRecord


CHECKPOINT_VERSION = 1
INDEX_SCHEMA_VERSION = 1
TRANSACTION_RECORDS = 5_000
_INDEX_NAME = "normalized.sqlite3"
_CHECKPOINT_NAME = "checkpoint.json"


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


def _within(root: Path, candidate: Path) -> Path:
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError("path must be inside working root") from error
    return resolved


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
    """Best effort directory sync; opening directories is unsupported on Windows."""

    try:
        descriptor = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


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
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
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
        columns = tuple(
            row[1] for row in connection.execute("PRAGMA table_info('messages')")
        )
        expected_columns = (
            "message_key",
            "conversation_id",
            "conversation_name",
            "conversation_type",
            "sender_id",
            "sender_name",
            "sent_at",
            "sent_at_iso",
            "content",
            "message_id",
        )
        if columns != expected_columns:
            raise CheckpointError("normalized index schema mismatch")
        indexes = {
            row[1]: tuple(
                item[2]
                for item in connection.execute(f"PRAGMA index_info('{row[1]}')")
            )
            for row in connection.execute("PRAGMA index_list('messages')")
        }
        if indexes.get("messages_sort") != (
            "sent_at",
            "message_id",
            "conversation_id",
        ):
            raise CheckpointError("normalized index sort index mismatch")
        metadata = dict(connection.execute("SELECT key, value FROM metadata"))
        if metadata.get("schema_version") != str(INDEX_SCHEMA_VERSION):
            raise CheckpointError("normalized index schema version mismatch")
        if metadata.get("input_identity_digest") != expected_digest:
            raise CheckpointError("normalized index input identity mismatch")
        count = int(connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
        if count != expected_count:
            raise CheckpointError("normalized index record count mismatch")
        return connection
    except (OSError, sqlite3.Error, ValueError) as error:
        if connection is not None:
            connection.close()
        raise CheckpointError("normalized index validation failed") from error
    except BaseException:
        if connection is not None:
            connection.close()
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
        owned = tuple(
            _within(
                self.root,
                Path(path) if Path(path).is_absolute() else self.root / Path(path),
            )
            for path in owned_partial_outputs
        )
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
            iterator = iter(records)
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

            # A checkpoint and SQLite file cannot be replaced as one filesystem
            # transaction.  Detach any old index identity first, so interruption
            # before the final checkpoint always leaves a restartable DECODED job.
            if self._checkpoint.index_sha256 is not None:
                self._write_checkpoint(_Checkpoint(PipelinePhase.DECODED))
            os.replace(temporary_index, self.index_path)
            temporary_index = None
            _fsync_directory(self.root)
            self._write_checkpoint(checkpoint)
            verified = self._validated_connection(checkpoint)
            return NormalizedIndex(self.index_path, verified, committed_batches)
        except PipelineCancelled:
            if connection is not None:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                connection.close()
                connection = None
            self._remove_temporary_index(temporary_index)
            temporary_index = None
            self._remove_owned(owned)
            raise
        except BaseException:
            if connection is not None:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                connection.close()
            self._remove_temporary_index(temporary_index)
            self._remove_owned(owned)
            raise

    def _remove_temporary_index(self, path: Path | None) -> None:
        if path is None:
            return
        for owned_path in (path, Path(str(path) + "-journal")):
            try:
                owned_path.unlink()
            except FileNotFoundError:
                pass

    def _remove_owned(self, paths: Sequence[Path]) -> None:
        for path in paths:
            try:
                path.unlink()
            except FileNotFoundError:
                pass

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
