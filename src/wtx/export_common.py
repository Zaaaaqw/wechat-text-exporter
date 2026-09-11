"""Shared streaming and publication mechanics for final data exports."""

from __future__ import annotations

from datetime import timedelta, timezone
import os
from pathlib import Path
import stat
from typing import Callable, Iterator, TextIO

from .domain import MessageRecord
from .pipeline import (
    NormalizedIndex,
    PipelineCancelled,
    _atomic_replace,
    _delete_pipeline_file,
    _is_reparse,
    _owned_path,
    _publication_lock,
    _verified_pipeline_file,
)


EXPORT_FIELDS = (
    "conversation_id",
    "conversation_name",
    "conversation_type",
    "sender_id",
    "sender_name",
    "sent_at",
    "content",
    "message_id",
)
LOCAL_TIMEZONE = timezone(timedelta(hours=8))


class ExportError(RuntimeError):
    """A final data export could not be safely published."""


def record_mapping(record: MessageRecord) -> dict[str, str]:
    """Return an approved-order export row with an explicit local UTC offset."""

    return {
        "conversation_id": record.conversation_id,
        "conversation_name": record.conversation_name,
        "conversation_type": record.conversation_type.value,
        "sender_id": record.sender_id,
        "sender_name": record.sender_name,
        "sent_at": record.sent_at.astimezone(LOCAL_TIMEZONE).isoformat(
            timespec="microseconds"
        ),
        "content": record.content,
        "message_id": record.message_id,
    }


def _assert_no_reparse_component(path: Path) -> None:
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current = current / component
        if _is_reparse(current):
            raise ValueError("output root must not contain a reparse point")


def _output_paths(output_root: Path | str, suffix: str) -> tuple[Path, Path, Path]:
    root = Path(os.path.abspath(Path(output_root)))
    try:
        _assert_no_reparse_component(root)
    except OSError:
        raise ValueError("output root inspection failed") from None
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise ValueError("output root is unavailable") from None
    if not root.is_dir():
        raise ValueError("output root must be a directory")
    try:
        _assert_no_reparse_component(root)
    except OSError:
        raise ValueError("output root inspection failed") from None

    partial = _owned_path(root, f"messages.{suffix}.partial")
    complete = root / f"messages.{suffix}"
    try:
        if _is_reparse(complete):
            raise ValueError("complete output must not be a reparse point")
    except OSError:
        raise ValueError("complete output inspection failed") from None
    if complete.exists() and not complete.is_file():
        raise ValueError("complete output must be a regular file")
    return root, partial, complete


def _close_iterator(iterator: Iterator[MessageRecord]) -> None:
    close = getattr(iterator, "close", None)
    if close is not None:
        close()


def _owned_partial_identity(
    target: TextIO, path: Path
) -> tuple[int | None, int | None]:
    try:
        opened = os.fstat(target.fileno())
        linked = os.lstat(path)
    except OSError:
        raise ExportError("partial identity inspection failed") from None
    opened_identity = (
        getattr(opened, "st_dev", None),
        getattr(opened, "st_ino", None),
    )
    linked_identity = (
        getattr(linked, "st_dev", None),
        getattr(linked, "st_ino", None),
    )
    if (
        not stat.S_ISREG(opened.st_mode)
        or not stat.S_ISREG(linked.st_mode)
        or getattr(opened, "st_nlink", 0) != 1
        or getattr(linked, "st_nlink", 0) != 1
        or bool(getattr(linked, "st_file_attributes", 0) & 0x400)
        or opened_identity != linked_identity
    ):
        raise ExportError("partial identity invalid")
    return opened_identity


def publish_text_export(
    index: NormalizedIndex,
    output_root: Path | str,
    suffix: str,
    encoding: str,
    newline: str,
    writer: Callable[
        [TextIO, Iterator[MessageRecord], Callable[[], bool]], None
    ],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> Path:
    """Stream one index traversal and atomically replace one final output."""

    root, partial, complete = _output_paths(output_root, suffix)
    cancelled = cancel_requested or (lambda: False)
    partial_owned = False
    partial_identity: tuple[int | None, int | None] | None = None
    try:
        with _publication_lock(root, cancelled):
            if partial.exists():
                try:
                    residue = _delete_pipeline_file(partial)
                except Exception:
                    residue = partial.name
                if residue is not None:
                    cleanup_error = ExportError(
                        f"{suffix.upper()} stale partial cleanup failed"
                    )
                    cleanup_error.cleanup_failures = (residue,)
                    raise cleanup_error

            iterator: Iterator[MessageRecord] | None = None
            try:
                with partial.open("x", encoding=encoding, newline=newline) as target:
                    partial_identity = _owned_partial_identity(target, partial)
                    partial_owned = True
                    iterator = iter(index.iter_messages())
                    try:
                        writer(target, iterator, cancelled)
                    except BaseException:
                        failed_iterator = iterator
                        iterator = None
                        try:
                            _close_iterator(failed_iterator)
                        except BaseException:
                            pass
                        raise
                    completed_iterator = iterator
                    iterator = None
                    _close_iterator(completed_iterator)
                    if cancelled():
                        raise PipelineCancelled(f"{suffix.upper()} export cancelled")
                    target.flush()
                    os.fsync(target.fileno())
                    if cancelled():
                        raise PipelineCancelled(f"{suffix.upper()} export cancelled")
                exists, published_identity = _verified_pipeline_file(partial)
                if not exists or published_identity != partial_identity:
                    raise ExportError(f"{suffix.upper()} partial identity changed")
                if cancelled():
                    raise PipelineCancelled(f"{suffix.upper()} export cancelled")
                _atomic_replace(partial, complete)
                partial_owned = False
                return complete
            finally:
                if iterator is not None:
                    try:
                        _close_iterator(iterator)
                    except BaseException:
                        pass
    except BaseException as error:
        cleanup_failure: str | None = None
        if partial_owned:
            try:
                cleanup_failure = _delete_pipeline_file(partial, partial_identity)
            except BaseException:
                cleanup_failure = partial.name

        if isinstance(error, (PipelineCancelled, KeyboardInterrupt, SystemExit)):
            public_error: BaseException = error
        elif isinstance(error, ExportError):
            public_error = error
        else:
            public_error = ExportError(f"{suffix.upper()} export failed")
        if cleanup_failure is not None:
            try:
                setattr(public_error, "cleanup_failures", (cleanup_failure,))
            except BaseException:
                pass
        raise public_error from None
