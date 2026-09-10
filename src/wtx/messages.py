"""Bounded streaming parser for decoded message database shards."""

from __future__ import annotations

from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
import re
import sqlite3
from typing import Iterable, Iterator, NamedTuple
from xml.etree import ElementTree

import zstandard

from .contacts import ContactDirectory
from .domain import ConversationType, MessageRecord
from .schema import (
    AdapterProfileError,
    DatabaseRole,
    SchemaError,
    TableAdapter,
    Wechat411363Adapter,
    open_readonly_database,
    probe_tables,
    quote_identifier,
)


FETCH_BATCH_SIZE = 1000
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024
MAX_RECENT_MESSAGE_IDS = 100_000
SHANGHAI_TIMEZONE = timezone(timedelta(hours=8), "Asia/Shanghai")
_MESSAGE_TABLE = re.compile(r"^Msg_[0-9A-Fa-f]+$")
_GROUP_PREFIX = re.compile(r"^([^:\n]+):\n", re.DOTALL)
_LOGICAL_COLUMNS = (
    "message_id",
    "conversation_id",
    "sender_id",
    "sent_at",
    "message_type",
    "message_subtype",
    "content",
)


class FieldTooLargeError(ValueError):
    """A message field exceeded its fixed parser limit."""


@dataclass(frozen=True)
class ShardDiagnostic:
    relative_path: str
    code: str
    detail: str


class MessageParseResult(NamedTuple):
    messages: Iterator[MessageRecord]
    diagnostics: list[ShardDiagnostic]


def _bounded_bytes(value: object) -> bytes:
    if isinstance(value, memoryview):
        size = value.nbytes
        raw = value.tobytes()
    elif isinstance(value, (bytes, bytearray)):
        size = len(value)
        raw = bytes(value)
    elif isinstance(value, str):
        encoded = bytearray()
        for offset in range(0, len(value), 64 * 1024):
            encoded.extend(
                value[offset : offset + 64 * 1024].encode(
                    "utf-8", errors="replace"
                )
            )
            if len(encoded) > MAX_DECOMPRESSED_BYTES:
                raise FieldTooLargeError("message field exceeds 16 MiB")
        raw = bytes(encoded)
        size = len(raw)
    else:
        raw = str(value).encode("utf-8", errors="replace")
        size = len(raw)
    if size > MAX_DECOMPRESSED_BYTES:
        raise FieldTooLargeError("message field exceeds 16 MiB")
    return raw


def _bounded_text(value: object) -> str:
    return _bounded_bytes(value).decode("utf-8", errors="replace")


def _decompress_zstd(value: object) -> str:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("zstd message content must be a blob")
    source = BytesIO(_bounded_bytes(value))
    with zstandard.ZstdDecompressor().stream_reader(source) as reader:
        decoded = bytearray()
        while len(decoded) <= MAX_DECOMPRESSED_BYTES:
            chunk = reader.read(
                min(64 * 1024, MAX_DECOMPRESSED_BYTES + 1 - len(decoded))
            )
            if not chunk:
                break
            decoded.extend(chunk)
    if len(decoded) > MAX_DECOMPRESSED_BYTES:
        raise FieldTooLargeError("decompressed message field exceeds 16 MiB")
    return bytes(decoded).decode("utf-8", errors="replace")


def _xml_text(value: object) -> str:
    raw = _bounded_bytes(value)
    root = ElementTree.fromstring(raw)
    node = root if root.tag.casefold() == "text" else root.find(".//text")
    if node is None:
        raise ValueError("XML text wrapper has no text element")
    parts: list[str] = []
    encoded_size = 0
    for part in node.itertext():
        bounded = _bounded_text(part)
        encoded_size += len(bounded.encode("utf-8", errors="replace"))
        if encoded_size > MAX_DECOMPRESSED_BYTES:
            raise FieldTooLargeError("XML message field exceeds 16 MiB")
        parts.append(bounded)
    return "".join(parts)


def _decode_content(value: object, mode: str) -> str:
    if mode == "plain":
        content = _bounded_text(value)
    elif mode == "xml":
        content = _xml_text(value)
    elif mode == "zstd":
        content = _decompress_zstd(value)
    else:  # Defensive: adapter validation owns the accepted mode set.
        raise AdapterProfileError(f"unsupported message content mode: {mode!r}")
    return content.replace("\r\n", "\n")


def _timestamp(value: object) -> datetime:
    numeric = float(value)
    if abs(numeric) >= 100_000_000_000:
        numeric /= 1000
    return datetime.fromtimestamp(numeric, SHANGHAI_TIMEZONE)


def _identifier(value: object, field: str) -> str:
    text = _bounded_text(value).strip()
    if not text:
        raise ValueError(f"{field} must be non-empty")
    return text


def _group_sender(content: str, sender_id: str) -> tuple[str, str]:
    match = _GROUP_PREFIX.match(content)
    if match is None:
        return sender_id, content
    prefixed_sender = match.group(1).strip()
    if not prefixed_sender or (sender_id and prefixed_sender != sender_id):
        return sender_id, content
    return prefixed_sender, content[match.end() :]


def _record(
    row: tuple[object, ...],
    contacts: ContactDirectory,
    adapter: Wechat411363Adapter,
) -> MessageRecord | None:
    (
        raw_message_id,
        raw_conversation_id,
        raw_sender_id,
        raw_sent_at,
        message_type,
        message_subtype,
        raw_content,
    ) = row
    mode = adapter.message_content_mode(message_type, message_subtype)
    if mode is None:
        return None
    message_id = _identifier(raw_message_id, "message_id")
    conversation_id = _identifier(raw_conversation_id, "conversation_id")
    sender_id = _bounded_text(raw_sender_id).strip()
    content = _decode_content(raw_content, mode)
    is_group = conversation_id.endswith("@chatroom")
    if is_group:
        sender_id, content = _group_sender(content, sender_id)
    if content == "":
        return None
    if not sender_id:
        # The concrete outgoing-row convention is deliberately deferred to the
        # Task 16 profile.  This deterministic fallback preserves attribution.
        sender_id = conversation_id
    group_id = conversation_id if is_group else None
    return MessageRecord(
        conversation_id=conversation_id,
        conversation_name=contacts.display_name(conversation_id),
        conversation_type=(
            ConversationType.GROUP if is_group else ConversationType.DIRECT
        ),
        sender_id=sender_id,
        sender_name=contacts.display_name(sender_id, group_id),
        sent_at=_timestamp(raw_sent_at),
        content=content,
        message_id=message_id,
    )


def _message_shapes(connection: sqlite3.Connection, profile: TableAdapter):
    shapes = tuple(
        shape
        for shape in probe_tables(connection)
        if _MESSAGE_TABLE.fullmatch(shape.table_name)
    )
    if not shapes:
        raise AdapterProfileError("shard contains no Msg_<hash> tables")
    for shape in shapes:
        profile.resolved_columns(shape)
    return tuple(sorted(shapes, key=lambda shape: shape.table_name))


def _iter_shard(
    path: Path,
    contacts: ContactDirectory,
    profile: TableAdapter,
    adapter: Wechat411363Adapter,
    diagnostics: list[ShardDiagnostic],
    seen_ids: OrderedDict[str, None],
) -> Iterator[MessageRecord]:
    with closing(open_readonly_database(path)) as connection:
        for shape in _message_shapes(connection, profile):
            resolved = profile.resolved_columns(shape)
            columns = tuple(resolved[name] for name in _LOGICAL_COLUMNS)
            select_list = ", ".join(quote_identifier(column) for column in columns)
            order = ", ".join(
                quote_identifier(resolved[name]) for name in ("sent_at", "message_id")
            )
            query = (
                f"SELECT {select_list} FROM {quote_identifier(shape.table_name)} "
                f"ORDER BY {order}"
            )
            cursor = connection.execute(query)
            try:
                while True:
                    batch = cursor.fetchmany(FETCH_BATCH_SIZE)
                    if not batch:
                        break
                    for row in batch:
                        try:
                            record = _record(row, contacts, adapter)
                        except FieldTooLargeError as error:
                            diagnostics.append(
                                ShardDiagnostic(path.name, "FIELD_TOO_LARGE", str(error))
                            )
                            continue
                        except (
                            ValueError,
                            TypeError,
                            OverflowError,
                            ElementTree.ParseError,
                            zstandard.ZstdError,
                        ) as error:
                            diagnostics.append(
                                ShardDiagnostic(path.name, "ROW_INVALID", str(error))
                            )
                            continue
                        if record is None or record.message_id in seen_ids:
                            continue
                        seen_ids[record.message_id] = None
                        if len(seen_ids) > MAX_RECENT_MESSAGE_IDS:
                            seen_ids.popitem(last=False)
                        yield record
            finally:
                cursor.close()


def iter_text_messages(
    shard_paths: Iterable[Path],
    contacts: ContactDirectory,
    adapter: Wechat411363Adapter,
) -> MessageParseResult:
    """Stream deterministic shard/table order; Task 9 owns global sort/dedup."""

    paths = tuple(
        sorted((Path(path) for path in shard_paths), key=lambda path: str(path))
    )
    diagnostics: list[ShardDiagnostic] = []

    def generate() -> Iterator[MessageRecord]:
        try:
            profile = adapter.table(DatabaseRole.MESSAGES)
            if profile.logical_columns != _LOGICAL_COLUMNS or not adapter.message_rules:
                raise AdapterProfileError(
                    "4.1.13.63 message type/column mapping awaits Task 16 verification"
                )
        except AdapterProfileError as error:
            diagnostics.append(ShardDiagnostic("", "ADAPTER_UNVERIFIED", str(error)))
            return
        seen_ids: OrderedDict[str, None] = OrderedDict()
        for path in paths:
            try:
                yield from _iter_shard(
                    path, contacts, profile, adapter, diagnostics, seen_ids
                )
            except (sqlite3.DatabaseError, OSError) as error:
                diagnostics.append(
                    ShardDiagnostic(path.name, "SHARD_UNREADABLE", str(error))
                )
            except (AdapterProfileError, SchemaError) as error:
                diagnostics.append(
                    ShardDiagnostic(path.name, "SCHEMA_UNSUPPORTED", str(error))
                )

    return MessageParseResult(generate(), diagnostics)
