"""Bounded streaming record analysis shared by build and verification."""

from __future__ import annotations

import codecs
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import io
import json
from pathlib import Path
from typing import BinaryIO, Iterable

from .export_common import EXPORT_FIELDS
from .export_csv import restore_csv_value
from .manifest_files import HASH_CHUNK_BYTES, read_verified


MIB = 1024 * 1024
MAX_JSON_VALUE_CHARS = 64 * MIB
MAX_METADATA_CHARS = MIB
HTML_START = b'<script id="archive-data" type="application/json">'
HTML_END = b"</script>"
MODULUS = 1 << 256


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> object:
    raise ValueError("nonfinite JSON number")


STRICT_DECODER = json.JSONDecoder(
    object_pairs_hook=_unique_object, parse_constant=_reject_constant
)


def strict_json_loads(value: str) -> object:
    return json.loads(
        value, object_pairs_hook=_unique_object, parse_constant=_reject_constant
    )


@dataclass(frozen=True)
class Analysis:
    record_count: int
    single_conversation_count: int
    group_conversation_count: int
    earliest: str | None
    latest: str | None
    ordered_sha256: str
    multiset_sha256: str
    application_version: str | None = None
    adapter_version: str | None = None


class _Accumulator:
    def __init__(self) -> None:
        self.count = 0
        self.direct: set[str] = set()
        self.group: set[str] = set()
        self.earliest: str | None = None
        self.latest: str | None = None
        self.ordered = hashlib.sha256(b"wtx-record-order-v1\0")
        self.total = self.squares = self.xor = 0

    def add(self, row: object) -> None:
        if not isinstance(row, dict) or set(row) != set(EXPORT_FIELDS):
            raise ValueError("invalid export row")
        if any(not isinstance(row.get(field), str) for field in EXPORT_FIELDS):
            raise ValueError("invalid export value")
        kind, conversation = row["conversation_type"], row["conversation_id"]
        if kind == "direct":
            self.direct.add(conversation)
        elif kind == "group":
            self.group.add(conversation)
        else:
            raise ValueError("invalid conversation type")
        when = _canonical_export_time(row["sent_at"])
        self.earliest = when if self.earliest is None else min(self.earliest, when)
        self.latest = when if self.latest is None else max(self.latest, when)
        values = [row[field] for field in EXPORT_FIELDS]
        encoded = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        item = hashlib.sha256(b"wtx-record-v1\0" + encoded).digest()
        self.ordered.update(len(encoded).to_bytes(8, "big"))
        self.ordered.update(encoded)
        number = int.from_bytes(item, "big")
        self.total = (self.total + number) % MODULUS
        self.squares = (self.squares + number * number) % MODULUS
        self.xor ^= number
        self.count += 1

    def finish(self, metadata: object = None) -> Analysis:
        application = adapter = None
        if metadata is not None:
            if not isinstance(metadata, dict):
                raise ValueError("invalid export metadata")
            application = metadata.get("application_version")
            adapter = metadata.get("adapter_version")
            if not isinstance(application, str) or not isinstance(adapter, str):
                raise ValueError("missing export versions")
        packed = (
            self.count.to_bytes(8, "big")
            + self.total.to_bytes(32, "big")
            + self.squares.to_bytes(32, "big")
            + self.xor.to_bytes(32, "big")
        )
        return Analysis(
            self.count,
            len(self.direct),
            len(self.group),
            self.earliest,
            self.latest,
            self.ordered.hexdigest(),
            hashlib.sha256(b"wtx-record-multiset-v1\0" + packed).hexdigest(),
            application,
            adapter,
        )


class _JsonReader:
    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._chunks = iter(chunks)
        self._decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.text, self.position, self.eof = "", 0, False

    def _fill(self) -> bool:
        if self.eof:
            return False
        if self.position:
            self.text, self.position = self.text[self.position :], 0
        try:
            self.text += self._decoder.decode(next(self._chunks))
        except StopIteration:
            self.text += self._decoder.decode(b"", final=True)
            self.eof = True
        return True

    def _space(self) -> None:
        while True:
            while self.position < len(self.text) and self.text[self.position].isspace():
                self.position += 1
            if self.position < len(self.text) or not self._fill():
                return

    def peek(self) -> str:
        self._space()
        if self.position >= len(self.text):
            raise ValueError("truncated JSON")
        return self.text[self.position]

    def take(self, token: str) -> None:
        if self.peek() != token:
            raise ValueError("unexpected JSON token")
        self.position += 1

    def value(self, limit: int) -> object:
        self._space()
        while True:
            start = self.position
            try:
                value, end = STRICT_DECODER.raw_decode(self.text, start)
            except json.JSONDecodeError:
                if len(self.text) - start > limit or not self._fill():
                    raise ValueError("invalid or oversized JSON value") from None
                continue
            if end - start > limit:
                raise ValueError("oversized JSON value")
            self.position = end
            return value

    def finished(self) -> None:
        self._space()
        while not self.eof:
            self._fill()
            self._space()
        if self.position != len(self.text):
            raise ValueError("trailing JSON data")


def _json_analysis(chunks: Iterable[bytes]) -> Analysis:
    source = _JsonReader(chunks)
    source.take("{")
    if source.value(128) != "metadata":
        raise ValueError("invalid JSON layout")
    source.take(":")
    metadata = source.value(MAX_METADATA_CHARS)
    source.take(",")
    if source.value(128) != "messages":
        raise ValueError("invalid JSON layout")
    source.take(":")
    source.take("[")
    result = _Accumulator()
    if source.peek() != "]":
        while True:
            result.add(source.value(MAX_JSON_VALUE_CHARS))
            if source.peek() == "]":
                break
            source.take(",")
    source.take("]")
    source.take("}")
    source.finished()
    return result.finish(metadata)


def _chunks(source: BinaryIO) -> Iterable[bytes]:
    while True:
        chunk = source.read(HASH_CHUNK_BYTES)
        if not chunk:
            return
        yield chunk


def _html_json_chunks(source: BinaryIO) -> Iterable[bytes]:
    buffer = b""
    while True:
        position = buffer.find(HTML_START)
        if position >= 0:
            buffer = buffer[position + len(HTML_START) :]
            break
        chunk = source.read(HASH_CHUNK_BYTES)
        if not chunk:
            raise ValueError("HTML archive data missing")
        buffer += chunk
        position = buffer.find(HTML_START)
        if position >= 0:
            buffer = buffer[position + len(HTML_START) :]
            break
        if len(buffer) > len(HTML_START):
            buffer = buffer[-(len(HTML_START) - 1) :]
    while True:
        position = buffer.find(HTML_END)
        if position >= 0:
            yield buffer[:position]
            return
        keep = len(HTML_END) - 1
        if len(buffer) > keep:
            yield buffer[:-keep]
            buffer = buffer[-keep:]
        chunk = source.read(HASH_CHUNK_BYTES)
        if not chunk:
            raise ValueError("HTML archive data truncated")
        buffer += chunk


def _csv_analysis(source: BinaryIO) -> Analysis:
    target = io.TextIOWrapper(source, encoding="utf-8-sig", newline="")
    previous = csv.field_size_limit()
    csv.field_size_limit(MAX_JSON_VALUE_CHARS)
    try:
        reader = csv.DictReader(target)
        if tuple(reader.fieldnames or ()) != EXPORT_FIELDS:
            raise ValueError("invalid CSV header")
        result = _Accumulator()
        for row in reader:
            if None in row or any(value is None for value in row.values()):
                raise ValueError("invalid CSV row")
            result.add({key: restore_csv_value(value) for key, value in row.items()})
        return result.finish()
    finally:
        csv.field_size_limit(previous)
        target.detach()


def _canonical_export_time(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(hours=8):
        raise ValueError("export time must use +08:00")
    canonical = parsed.isoformat(timespec="microseconds")
    if canonical != value:
        raise ValueError("export time is not canonical")
    return canonical


def analyze(path: Path) -> tuple[str, int, Analysis]:
    if path.name == "messages.csv":
        parser = _csv_analysis
    elif path.name == "messages.json":
        parser = lambda source: _json_analysis(_chunks(source))
    elif path.name == "messages.html":
        parser = lambda source: _json_analysis(_html_json_chunks(source))
    else:
        raise ValueError("unexpected export name")
    digest, size, analysis = read_verified(path, parser)
    assert isinstance(analysis, Analysis)
    return digest, size, analysis


def summary_dict(analysis: Analysis) -> dict[str, object]:
    return {
        "single_conversation_count": analysis.single_conversation_count,
        "group_conversation_count": analysis.group_conversation_count,
        "total_message_count": analysis.record_count,
        "earliest": analysis.earliest,
        "latest": analysis.latest,
    }


def parity(analysis: Analysis) -> dict[str, object]:
    return {
        "record_count": analysis.record_count,
        "ordered_sha256": analysis.ordered_sha256,
        "multiset_sha256": analysis.multiset_sha256,
    }
