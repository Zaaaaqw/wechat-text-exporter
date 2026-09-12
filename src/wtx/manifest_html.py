"""Bounded streaming tokenizer for the one real HTML archive-data element."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import BinaryIO, Iterator


CHUNK_BYTES = 1024 * 1024
MAX_OUTER_BYTES = 16 * CHUNK_BYTES
MAX_TAG_BYTES = 64 * 1024
_SCRIPT_END = b"</script>"
_VOID = frozenset(
    ("area", "base", "br", "col", "embed", "hr", "img", "input", "link",
     "meta", "param", "source", "track", "wbr")
)
_RAW_TEXT = frozenset(
    ("style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript")
)


class _Input:
    def __init__(self, source: BinaryIO) -> None:
        self.source = source
        self.buffer = b""
        self.position = 0
        self.eof = False

    def _fill(self) -> None:
        if self.eof:
            return
        self.buffer = self.buffer[self.position :]
        self.position = 0
        chunk = self.source.read(CHUNK_BYTES)
        if chunk:
            self.buffer += chunk
        else:
            self.eof = True

    def peek(self, count: int) -> bytes:
        while len(self.buffer) - self.position < count and not self.eof:
            self._fill()
        return self.buffer[self.position : self.position + count]

    def byte(self) -> int:
        value = self.peek(1)
        if not value:
            raise ValueError("truncated HTML tag")
        self.position += 1
        return value[0]

    def seek_tag(self) -> tuple[bool, int]:
        skipped = 0
        while self.peek(1):
            found = self.buffer.find(b"<", self.position)
            if found >= 0:
                skipped += found - self.position
                self.position = found
                return True, skipped
            skipped += len(self.buffer) - self.position
            self.position = len(self.buffer)
        return False, skipped

    def until(self, delimiter: bytes) -> Iterator[bytes]:
        needle = delimiter.lower()
        while True:
            remaining = self.peek(1)
            if not remaining:
                raise ValueError("unclosed HTML section")
            view = self.buffer[self.position :]
            found = view.lower().find(needle)
            if found >= 0:
                if found:
                    yield view[:found]
                self.position += found + len(needle)
                return
            keep = min(len(view), len(needle) - 1)
            count = len(view) - keep
            if count:
                yield view[:count]
                self.position += count
            if self.eof:
                raise ValueError("unclosed HTML section")
            self._fill()

    def tag(self) -> bytes:
        if self.byte() != ord("<"):
            raise ValueError("invalid HTML tag")
        token = bytearray(b"<")
        quote = None
        while len(token) < MAX_TAG_BYTES:
            value = self.byte()
            token.append(value)
            if quote is not None:
                if value == quote:
                    quote = None
            elif value in (ord('"'), ord("'")):
                quote = value
            elif value == ord(">"):
                return bytes(token)
        raise ValueError("oversized HTML tag")


class _TagParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.events: list[tuple[str, str, list[tuple[str, str | None]]]] = []

    def handle_starttag(self, tag, attrs) -> None:
        self.events.append(("start", tag, attrs))

    def handle_startendtag(self, tag, attrs) -> None:
        self.events.append(("empty", tag, attrs))

    def handle_endtag(self, tag) -> None:
        self.events.append(("end", tag, []))


def _parse_tag(token: bytes) -> tuple[str, str, list[tuple[str, str | None]]]:
    try:
        decoded = token.decode("utf-8", "strict")
    except UnicodeError:
        raise ValueError("invalid HTML tag encoding") from None
    parser = _TagParser()
    try:
        parser.feed(decoded)
        parser.close()
    except (AssertionError, ValueError):
        raise ValueError("invalid HTML tag") from None
    if len(parser.events) != 1:
        raise ValueError("invalid HTML tag")
    return parser.events[0]


def html_archive_chunks(source: BinaryIO) -> Iterator[bytes]:
    """Yield only the unique live DOM archive JSON, not comment/script decoys."""

    stream = _Input(source)
    outer_bytes = 0
    stack: list[str] = []
    saw_html = saw_body = closed_html = False
    archive_count = 0

    def spend(count: int) -> None:
        nonlocal outer_bytes
        outer_bytes += count
        if outer_bytes > MAX_OUTER_BYTES:
            raise ValueError("oversized HTML structure")

    def skip(delimiter: bytes) -> None:
        for piece in stream.until(delimiter):
            spend(len(piece))

    while True:
        found, skipped = stream.seek_tag()
        spend(skipped)
        if not found:
            break
        if stream.peek(4) == b"<!--":
            stream.position += 4
            skip(b"-->")
            continue
        if stream.peek(9) == b"<![CDATA[":
            stream.position += 9
            skip(b"]]>")
            continue
        token = stream.tag()
        spend(len(token))
        if token.lower() == b"<!doctype html>":
            if saw_html or stack:
                raise ValueError("misplaced HTML declaration")
            continue
        kind, tag, attrs = _parse_tag(token)
        if kind == "end":
            if not stack or stack[-1] != tag:
                raise ValueError("unbalanced HTML element")
            if tag == "html":
                if not saw_body:
                    raise ValueError("HTML body missing")
                closed_html = True
            stack.pop()
            continue
        if closed_html:
            raise ValueError("trailing HTML element")
        if tag == "html":
            if stack or saw_html or kind != "start":
                raise ValueError("invalid HTML root")
            saw_html = True
        elif tag == "head":
            if stack != ["html"] or saw_body or kind != "start":
                raise ValueError("invalid HTML head")
        elif tag == "body":
            if stack != ["html"] or saw_body or kind != "start":
                raise ValueError("invalid HTML body")
            saw_body = True
        elif not stack or (saw_body and "body" not in stack):
            raise ValueError("HTML element outside document body")
        if tag == "plaintext":
            raise ValueError("unsupported HTML raw-text element")
        ids = [value for key, value in attrs if key == "id"]
        if len(ids) > 1:
            raise ValueError("duplicate HTML id attribute")
        is_archive = ids == ["archive-data"]
        in_template = "template" in stack
        if is_archive and not in_template:
            archive_count += 1
            types = [value for key, value in attrs if key == "type"]
            if (
                archive_count != 1
                or tag != "script"
                or kind != "start"
                or "body" not in stack
                or types != ["application/json"]
                or any(key == "src" for key, _value in attrs)
            ):
                raise ValueError("invalid HTML archive element")
        if kind == "empty" and tag not in _VOID:
            raise ValueError("invalid empty HTML element")
        if tag not in _VOID:
            stack.append(tag)
        if is_archive and not in_template:
            yield from stream.until(_SCRIPT_END)
            stack.pop()
        elif tag == "script":
            skip(_SCRIPT_END)
            stack.pop()
        elif tag in _RAW_TEXT:
            skip(("</" + tag + ">").encode("ascii"))
            stack.pop()
    if archive_count != 1 or not saw_html or not saw_body or not closed_html or stack:
        raise ValueError("HTML archive structure incomplete")
