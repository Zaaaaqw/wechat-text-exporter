"""Bounded streaming parser for decoded message database shards."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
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
SHANGHAI_TIMEZONE = timezone(timedelta(hours=8), "Asia/Shanghai")
_MESSAGE_TABLE = re.compile(r"^Msg_[0-9A-Fa-f]+$")
_GROUP_PREFIX = re.compile(r"^([^:\n]+):\n", re.DOTALL)
_SENDER_IDENTIFIER_411365 = re.compile(
    r"(?:wxid_[a-z0-9]{6,40}|gh_[a-z0-9_]{3,40}|[a-zA-Z][a-zA-Z0-9_]{3,40})"
)
_XML_DECLARATION = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_LOGICAL_COLUMNS = (
    "message_id",
    "conversation_id",
    "sender_id",
    "sent_at",
    "message_type",
    "message_subtype",
    "direction",
    "content",
)
_LOGICAL_COLUMNS_411365 = (
    "message_id",
    "stored_sender_id",
    "sent_at",
    "message_type",
    "message_content",
    "compress_content",
)
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class FieldTooLargeError(ValueError):
    """A message field exceeded its fixed parser limit."""


class MessageRowError(ValueError):
    """A row is invalid, with a public fixed diagnostic token."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class ShardDiagnostic:
    relative_path: str
    code: str
    detail: str


class MessageParseResult(NamedTuple):
    messages: Iterator[MessageRecord]
    diagnostics: list[ShardDiagnostic]
    successful_shards: list[str]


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


def _decompress_zstd_bytes(value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise MessageRowError("INVALID_COMPRESSED_TEXT")
    source = BytesIO(_bounded_bytes(value))
    try:
        with zstandard.ZstdDecompressor().stream_reader(source) as reader:
            decoded = bytearray()
            while len(decoded) <= MAX_DECOMPRESSED_BYTES:
                chunk = reader.read(
                    min(64 * 1024, MAX_DECOMPRESSED_BYTES + 1 - len(decoded))
                )
                if not chunk:
                    break
                decoded.extend(chunk)
    except zstandard.ZstdError as error:
        raise MessageRowError("INVALID_COMPRESSED_TEXT") from error
    if len(decoded) > MAX_DECOMPRESSED_BYTES:
        raise FieldTooLargeError("decompressed message field exceeds 16 MiB")
    return bytes(decoded)


def _decompress_zstd(value: object) -> str:
    return _decompress_zstd_bytes(value).decode("utf-8", errors="replace")


def _decode_bytes_411365(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gbk", errors="replace")


def _decompress_zstd_411365(value: object) -> str:
    return _decode_bytes_411365(_decompress_zstd_bytes(value))


def _xml_text(value: object) -> str:
    raw = _bounded_bytes(value)
    if _has_xml_declaration(raw):
        raise MessageRowError("INVALID_XML")
    try:
        root = ElementTree.fromstring(raw)
    except (ElementTree.ParseError, ValueError) as error:
        raise MessageRowError("INVALID_XML") from error
    node = root if root.tag.casefold() == "text" else root.find(".//text")
    if node is None:
        raise MessageRowError("INVALID_XML")
    parts: list[str] = []
    encoded_size = 0
    for part in node.itertext():
        bounded = _bounded_text(part)
        encoded_size += len(bounded.encode("utf-8", errors="replace"))
        if encoded_size > MAX_DECOMPRESSED_BYTES:
            raise FieldTooLargeError("XML message field exceeds 16 MiB")
        parts.append(bounded)
    return "".join(parts)


def _xml_encoding(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return "utf-32"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if raw.startswith(b"\x00\x00\x00<"):
        return "utf-32-be"
    if raw.startswith(b"<\x00\x00\x00"):
        return "utf-32-le"
    if raw.startswith(b"\x00<\x00"):
        return "utf-16-be"
    if raw.startswith(b"<\x00"):
        return "utf-16-le"
    return "utf-8-sig"


def _has_xml_declaration(raw: bytes) -> bool:
    try:
        text = raw.decode(_xml_encoding(raw), errors="strict")
    except (LookupError, UnicodeError) as error:
        raise MessageRowError("INVALID_XML") from error
    position = 0
    while True:
        opening = text.find("<", position)
        if opening < 0:
            return False
        if text.startswith("<!--", opening):
            closing = text.find("-->", opening + 4)
            if closing < 0:
                return False
            position = closing + 3
            continue
        if text.startswith("<![CDATA[", opening):
            closing = text.find("]]>", opening + 9)
            if closing < 0:
                return False
            position = closing + 3
            continue
        if text.startswith("<?", opening):
            closing = text.find("?>", opening + 2)
            if closing < 0:
                return False
            position = closing + 2
            continue
        if _XML_DECLARATION.match(text, opening):
            return True
        position = opening + 1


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
    try:
        numeric = float(value)
        if abs(numeric) >= 100_000_000_000:
            numeric /= 1000
        return datetime.fromtimestamp(numeric, SHANGHAI_TIMEZONE)
    except (OverflowError, OSError, TypeError, ValueError) as error:
        raise MessageRowError("INVALID_TIMESTAMP") from error


def _identifier(value: object, field: str) -> str:
    text = _bounded_text(value).strip()
    if not text:
        raise MessageRowError("INVALID_IDENTIFIER")
    return text


def _group_sender_prefix(content: str) -> tuple[str | None, str]:
    match = _GROUP_PREFIX.match(content)
    if match is None:
        return None, content
    prefixed_sender = match.group(1).strip()
    if not prefixed_sender:
        return None, content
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
        direction,
        raw_content,
    ) = row
    mode = adapter.message_content_mode(message_type, message_subtype)
    if mode is None or raw_content is None:
        return None
    message_id = (
        "" if raw_message_id is None else _bounded_text(raw_message_id).strip()
    )
    conversation_id = _identifier(raw_conversation_id, "conversation_id")
    stored_sender_id = (
        "" if raw_sender_id is None else _bounded_text(raw_sender_id).strip()
    )
    direction_role = adapter.message_direction(direction)
    if direction_role is None:
        raise MessageRowError("MISSING_SENDER")
    is_group = conversation_id.endswith("@chatroom")
    prefixed_sender_id: str | None = None
    if is_group and direction_role == "incoming" and mode in {"plain", "xml"}:
        prefixed_content = _bounded_text(raw_content).replace("\r\n", "\n")
        prefixed_sender_id, raw_content = _group_sender_prefix(prefixed_content)
    content = _decode_content(raw_content, mode)
    if is_group and direction_role == "incoming" and mode == "zstd":
        prefixed_sender_id, content = _group_sender_prefix(content)
    if content == "":
        return None
    sender_id = adapter.message_sender_id(
        stored_sender_id, prefixed_sender_id, direction_role
    )
    if sender_id is None:
        raise MessageRowError("MISSING_SENDER")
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


def _name2id_maps(
    connection: sqlite3.Connection,
) -> tuple[dict[int, str], dict[str, str]]:
    shapes = tuple(
        shape
        for shape in probe_tables(connection)
        if shape.table_name.casefold() == "name2id"
        and shape.accepted_column("user_name") is not None
    )
    if len(shapes) != 1:
        raise AdapterProfileError("Name2Id(user_name) mapping is required")
    shape = shapes[0]
    user_name_column = shape.accepted_column("user_name")
    if user_name_column is None:  # Covered by the shape filter above.
        raise AdapterProfileError("Name2Id(user_name) mapping is required")
    query = (
        f"SELECT rowid, {quote_identifier(user_name_column)} "
        f"FROM {quote_identifier(shape.table_name)} ORDER BY rowid"
    )
    sender_by_rowid: dict[int, str] = {}
    conversation_by_hash: dict[str, str] = {}
    for raw_rowid, raw_user_name in connection.execute(query):
        try:
            rowid = int(raw_rowid)
            user_name = _identifier(raw_user_name, "user_name")
        except (MessageRowError, TypeError, ValueError, OverflowError):
            continue
        sender_by_rowid.setdefault(rowid, user_name)
        digest = hashlib.md5(user_name.encode("utf-8")).hexdigest()
        conversation_by_hash.setdefault(digest, user_name)
    if not conversation_by_hash:
        raise AdapterProfileError("Name2Id contains no usable mappings")
    return sender_by_rowid, conversation_by_hash


def _content_411365(
    message_content: object, compress_content: object
) -> str | None:
    """Prefer a valid zstd field, then fall back to the ordinary text field."""

    compressed: bytes | None = None
    if compress_content is not None:
        compressed = _bounded_bytes(compress_content)
        if compressed.startswith(_ZSTD_MAGIC):
            try:
                decoded = _decompress_zstd_411365(compressed).replace("\r\n", "\n")
                if decoded:
                    return decoded
            except MessageRowError:
                # Some rows retain a stale or damaged compressed field while the
                # ordinary message_content field remains usable.
                pass

    if message_content is not None:
        message_raw = _bounded_bytes(message_content)
        if message_raw.startswith(_ZSTD_MAGIC):
            try:
                return _decompress_zstd_411365(message_raw).replace("\r\n", "\n")
            except MessageRowError:
                message_raw = b""
        if message_raw:
            text = _decode_bytes_411365(message_raw).replace("\r\n", "\n")
            if text:
                return text

    if compressed:
        return _decode_bytes_411365(compressed).replace("\r\n", "\n")
    return None


def _sender_prefix_411365(content: str) -> tuple[str | None, str]:
    marker = content.find(":\n")
    if marker <= 0 or marker > 100:
        return None, content
    prefix = content[:marker]
    candidate = _SENDER_IDENTIFIER_411365.fullmatch(prefix)
    if candidate is None:
        return None, content
    sender_id = candidate.group(0)
    return sender_id, content[marker + 2 :]


def _record_411365(
    row: tuple[object, ...],
    conversation_id: str,
    sender_by_rowid: dict[int, str],
    contacts: ContactDirectory,
    known_sender_ids: frozenset[str] | None = None,
) -> MessageRecord | None:
    (
        raw_message_id,
        raw_sender_rowid,
        raw_sent_at,
        raw_message_type,
        message_content,
        compress_content,
    ) = row
    try:
        if int(raw_message_type) & 0xFFFF != 1:
            return None
    except (TypeError, ValueError, OverflowError) as error:
        raise MessageRowError("INVALID_MESSAGE_TYPE") from error

    content = _content_411365(message_content, compress_content)
    if not content:
        return None
    prefixed_sender_id, stripped_content = _sender_prefix_411365(content)
    known = (
        frozenset(sender_by_rowid.values())
        if known_sender_ids is None else known_sender_ids
    )
    if prefixed_sender_id not in known:
        prefixed_sender_id = None
    else:
        content = stripped_content
        if not content:
            return None

    sender_id = prefixed_sender_id
    if sender_id is None:
        try:
            sender_id = sender_by_rowid.get(int(raw_sender_rowid))
        except (TypeError, ValueError, OverflowError):
            sender_id = None
    if sender_id is None:
        raise MessageRowError("MISSING_SENDER")

    message_id = (
        "" if raw_message_id is None else _bounded_text(raw_message_id).strip()
    )
    is_group = conversation_id.endswith("@chatroom")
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


def _scoped_message_id_411365(
    shard_name: str, table_name: str, local_id: str,
    application_version: str = "4.1.13.65",
) -> str:
    """Namespace a table-local .65 ID without exposing source coordinates."""

    namespaces = {
        "4.1.13.65": (b"wtx-411365-message-id-v1\0", "w65:"),
        "4.1.15.6": (b"wtx-411156-message-id-v1\0", "w156:"),
        "4.1.15.9": (b"wtx-411159-message-id-v1\0", "w159:"),
    }
    seed, prefix = namespaces[application_version]
    digest = hashlib.sha256(seed)
    for value in (shard_name.casefold(), table_name.casefold(), local_id):
        encoded = value.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return prefix + digest.hexdigest()


def _iter_411365_shard(
    path: Path,
    contacts: ContactDirectory,
    profile: TableAdapter,
    diagnostics: list[ShardDiagnostic],
    application_version: str = "4.1.13.65",
) -> Iterator[MessageRecord]:
    with closing(open_readonly_database(path)) as connection:
        sender_by_rowid, conversation_by_hash = _name2id_maps(connection)
        known_sender_ids = frozenset(sender_by_rowid.values())
        for shape in _message_shapes(connection, profile):
            table_hash = shape.table_name[4:].casefold()
            conversation_id = conversation_by_hash.get(table_hash)
            if conversation_id is None:
                diagnostics.append(
                    ShardDiagnostic(
                        path.name,
                        "TABLE_UNMAPPED",
                        "CONVERSATION_MAPPING_MISSING",
                    )
                )
                continue
            resolved = profile.resolved_columns(shape)
            columns = tuple(resolved[name] for name in _LOGICAL_COLUMNS_411365)
            select_list = ", ".join(quote_identifier(column) for column in columns)
            order = ", ".join(
                quote_identifier(resolved[name])
                for name in ("sent_at", "message_id")
            )
            message_type = quote_identifier(resolved["message_type"])
            query = (
                f"SELECT {select_list} FROM {quote_identifier(shape.table_name)} "
                f"WHERE (CAST({message_type} AS INTEGER) & 65535) = 1 "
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
                            record = _record_411365(
                                row,
                                conversation_id,
                                sender_by_rowid,
                                contacts,
                                known_sender_ids,
                            )
                        except FieldTooLargeError:
                            diagnostics.append(
                                ShardDiagnostic(
                                    path.name,
                                    "FIELD_TOO_LARGE",
                                    "FIELD_TOO_LARGE",
                                )
                            )
                            continue
                        except MessageRowError as error:
                            diagnostics.append(
                                ShardDiagnostic(
                                    path.name, "ROW_INVALID", error.detail
                                )
                            )
                            continue
                        except (ValueError, TypeError, OverflowError):
                            diagnostics.append(
                                ShardDiagnostic(
                                    path.name, "ROW_INVALID", "INVALID_ROW"
                                )
                            )
                            continue
                        if record is not None:
                            if record.message_id:
                                record = replace(
                                    record,
                                    message_id=_scoped_message_id_411365(
                                        path.name,
                                        shape.table_name,
                                        record.message_id,
                                        application_version,
                                    ),
                                )
                            yield record
            finally:
                cursor.close()


def _iter_shard(
    path: Path,
    contacts: ContactDirectory,
    profile: TableAdapter,
    adapter: Wechat411363Adapter,
    diagnostics: list[ShardDiagnostic],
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
                        except FieldTooLargeError:
                            diagnostics.append(
                                ShardDiagnostic(
                                    path.name,
                                    "FIELD_TOO_LARGE",
                                    "FIELD_TOO_LARGE",
                                )
                            )
                            continue
                        except MessageRowError as error:
                            diagnostics.append(
                                ShardDiagnostic(
                                    path.name, "ROW_INVALID", error.detail
                                )
                            )
                            continue
                        except (ValueError, TypeError, OverflowError):
                            diagnostics.append(
                                ShardDiagnostic(
                                    path.name, "ROW_INVALID", "INVALID_ROW"
                                )
                            )
                            continue
                        if record is None:
                            continue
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
    successful_shards: list[str] = []

    def generate() -> Iterator[MessageRecord]:
        try:
            profile = adapter.table(DatabaseRole.MESSAGES)
            is_411365 = (
                adapter.version in ("4.1.13.65", "4.1.15.6", "4.1.15.9")
                and profile.logical_columns == _LOGICAL_COLUMNS_411365
            )
            is_legacy_profile = (
                profile.logical_columns == _LOGICAL_COLUMNS
                and adapter.message is not None
            )
            if not is_411365 and not is_legacy_profile:
                raise AdapterProfileError(
                    "message type/column mapping is incomplete"
                )
        except AdapterProfileError:
            diagnostics.append(
                ShardDiagnostic("", "ADAPTER_UNVERIFIED", "MESSAGE_PROFILE_UNVERIFIED")
            )
            return
        for path in paths:
            try:
                if is_411365:
                    yield from _iter_411365_shard(
                        path, contacts, profile, diagnostics, adapter.version
                    )
                else:
                    yield from _iter_shard(
                        path, contacts, profile, adapter, diagnostics
                    )
                successful_shards.append(path.name)
            except (sqlite3.DatabaseError, OSError):
                diagnostics.append(
                    ShardDiagnostic(path.name, "SHARD_UNREADABLE", "DATABASE_ERROR")
                )
            except (AdapterProfileError, SchemaError):
                diagnostics.append(
                    ShardDiagnostic(
                        path.name,
                        "SCHEMA_UNSUPPORTED",
                        "REQUIRED_COLUMNS_MISSING",
                    )
                )

    return MessageParseResult(generate(), diagnostics, successful_shards)
