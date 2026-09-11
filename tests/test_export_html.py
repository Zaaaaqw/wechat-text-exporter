from __future__ import annotations

from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from wtx.domain import ConversationType, MessageRecord
from wtx.export_common import EXPORT_FIELDS, record_mapping
from wtx.export_html import HTML_FIELDS, PAGE_SIZE, export_html
from wtx.pipeline import PipelineCancelled


TZ8 = timezone(timedelta(hours=8))


def record(
    message_id: str,
    content: str,
    *,
    conversation_id: str = "room@chatroom",
    conversation_name: str = "项目群",
    sender_id: str = "wxid_sender",
    sender_name: str = "小明",
    sent_at: datetime | None = None,
) -> MessageRecord:
    return MessageRecord(
        conversation_id=conversation_id,
        conversation_name=conversation_name,
        conversation_type=ConversationType.GROUP,
        sender_id=sender_id,
        sender_name=sender_name,
        sent_at=sent_at
        or datetime(2026, 9, 9, 4, 30, 1, 123456, tzinfo=timezone.utc),
        content=content,
        message_id=message_id,
    )


class CloseTrackingIterator:
    def __init__(self, rows):
        self._rows = iter(rows)
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._rows)

    def __length_hint__(self):
        raise AssertionError("the complete record stream must not be materialized")

    def close(self):
        self.closed = True


class StreamingIndex:
    def __init__(self, rows):
        self.rows = rows
        self.iterators: list[CloseTrackingIterator] = []
        self.calls = 0

    def iter_messages(self):
        self.calls += 1
        iterator = CloseTrackingIterator(self.rows)
        self.iterators.append(iterator)
        return iterator


class ArchiveParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.ids: list[str] = []
        self.labels: list[str] = []
        self.scripts: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self.tags: list[str] = []
        self._script: dict[str, str] | None = None
        self._script_data: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.tags.append(tag)
        if "id" in values:
            self.ids.append(values["id"])
        if tag == "label" and "for" in values:
            self.labels.append(values["for"])
        if tag == "link":
            self.links.append(values)
        if tag == "script":
            self._script = values
            self._script_data = []

    def handle_data(self, data):
        if self._script is not None:
            self._script_data.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            script = dict(self._script)
            script["data"] = "".join(self._script_data)
            self.scripts.append(script)
            self._script = None
            self._script_data = []


def parse_archive(path: Path) -> tuple[str, ArchiveParser, dict[str, object]]:
    source = path.read_text("utf-8")
    parser = ArchiveParser()
    parser.feed(source)
    data_script = next(script for script in parser.scripts if script.get("id") == "archive-data")
    return source, parser, json.loads(data_script["data"])


def identities(rows: list[dict[str, str]]) -> list[tuple[str, ...]]:
    return [tuple(row[field] for field in EXPORT_FIELDS) for row in rows]


def test_single_file_archive_embeds_safe_exact_records_and_no_network(
    tmp_path: Path,
) -> None:
    hostile = '</script><img src=x onerror="alert(1)"> & \u2028 \u2029'
    rows = [
        record("", hostile, conversation_name="<财务&研发>", sender_name="<管理员>"),
        record("id-2", "第二条😀", conversation_id="friend", conversation_name="单聊"),
    ]
    metadata = {"account": "当前账号</script>&", "version": "4.1.13.63"}
    index = StreamingIndex(rows)

    path = export_html(index, tmp_path, metadata)
    source, parser, document = parse_archive(path)
    lower = source.lower()

    assert path == tmp_path / "messages.html"
    assert "http://" not in lower and "https://" not in lower
    assert not any("src" in script for script in parser.scripts)
    assert not any(link.get("rel", "").lower() == "stylesheet" for link in parser.links)
    assert all(token not in source for token in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon"))
    assert tuple(document) == ("metadata", "messages")
    assert document["metadata"] == metadata
    assert HTML_FIELDS == EXPORT_FIELDS
    assert all(tuple(item) == EXPORT_FIELDS for item in document["messages"])
    assert identities(document["messages"]) == identities([record_mapping(row) for row in rows])
    assert document["messages"][0]["message_id"] == ""
    data_source = next(script["data"] for script in parser.scripts if script.get("id") == "archive-data")
    assert all(char not in data_source for char in "<>&\u2028\u2029")
    assert "\\u003c/script\\u003e" in data_source.lower()
    assert hostile not in source
    assert index.calls == 1
    assert index.iterators[0].closed


def test_semantic_accessible_filters_keyboard_pagination_and_noscript(
    tmp_path: Path,
) -> None:
    source, parser, _ = parse_archive(
        export_html(StreamingIndex([record("id", "正文")]), tmp_path, {})
    )

    required_controls = {"conversation-filter", "keyword-filter", "date-from", "date-to"}
    assert required_controls <= set(parser.ids)
    assert required_controls <= set(parser.labels)
    assert len(parser.ids) == len(set(parser.ids))
    assert {"header", "nav", "main", "section", "article", "footer", "noscript"} <= set(parser.tags)
    assert 'type="date"' in source
    assert 'aria-live="polite"' in source
    assert 'aria-label="上一页"' in source and 'aria-label="下一页"' in source
    assert "keydown" in source and "ArrowLeft" in source and "ArrowRight" in source
    assert "textContent" in source and "innerHTML" not in source
    assert f"const PAGE_SIZE={PAGE_SIZE};" in source
    assert PAGE_SIZE == 500
    assert ".slice(start,start+PAGE_SIZE)" in source
    assert re.search(r"<noscript>.*1.*</noscript>", source, re.DOTALL)


def test_executable_script_passes_node_check_and_initializes_with_dom_stub(
    tmp_path: Path,
) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is unavailable")
    rows = [
        record("greek", "ΟΣ"),
        record("german", "Straße"),
        record("cjk", "中文😀"),
    ]
    _, parser, _ = parse_archive(export_html(StreamingIndex(rows), tmp_path, {}))
    executable = next(
        script["data"]
        for script in parser.scripts
        if script.get("type") != "application/json"
    )
    script_path = tmp_path / "archive-script.js"
    script_path.write_text(executable, "utf-8")

    checked = subprocess.run(
        [node, "--check", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert checked.returncode == 0, checked.stderr

    data = next(
        script["data"]
        for script in parser.scripts
        if script.get("id") == "archive-data"
    )
    harness = f"""
class Element {{
  constructor(id) {{
    this.id=id; this.value=""; this.textContent=""; this.children=[];
    this.listeners={{}}; this.disabled=false; this.className=""; this.dateTime="";
  }}
  appendChild(node) {{ this.children.push(node); return node; }}
  replaceChildren(...nodes) {{ this.children=nodes; }}
  addEventListener(name, callback) {{ this.listeners[name]=callback; }}
  focus() {{}}
}}
const ids={json.dumps([
    "archive-data", "conversation-filter", "keyword-filter", "date-from",
    "date-to", "message-list", "result-status", "page-status",
    "previous-page", "next-page",
])};
const elements=new Map(ids.map(id=>[id,new Element(id)]));
elements.get("archive-data").textContent={json.dumps(data)};
const document={{
  getElementById(id) {{ return elements.get(id); }},
  createElement(tag) {{ return new Element(tag); }}
}};
"""
    started_path = tmp_path / "archive-startup.js"
    started_path.write_text(
        harness
        + executable
        + "\nfunction assertCount(term,count) {\n"
        + "  elements.get('keyword-filter').value=term;\n"
        + "  elements.get('keyword-filter').listeners.input();\n"
        + "  if(elements.get('message-list').children.length!==count) "
        + "throw new Error('search failed: '+term);\n}\n"
        + "if(elements.get('message-list').children.length!==3) "
        + "throw new Error('initial render failed');\n"
        + "if(caseFold('ΟΣ')!==caseFold('οσ')) throw new Error('sigma fold failed');\n"
        + "if(caseFold('Straße')!==caseFold('STRASSE')) throw new Error('eszett fold failed');\n"
        + "assertCount('οσ',1);\n"
        + "assertCount('STRASSE',1);\n"
        + "assertCount('中文😀',1);\n",
        "utf-8",
    )
    started = subprocess.run(
        [node, str(started_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert started.returncode == 0, started.stderr


def test_cancel_preserves_old_complete_closes_iterator_and_removes_partial(
    tmp_path: Path,
) -> None:
    complete = tmp_path / "messages.html"
    complete.write_text("old complete", "utf-8")
    calls = 0

    def cancel() -> bool:
        nonlocal calls
        calls += 1
        return calls >= 4

    index = StreamingIndex([record("private-id", "private body")])
    with pytest.raises(PipelineCancelled):
        export_html(index, tmp_path, {}, cancel_requested=cancel)

    assert complete.read_text("utf-8") == "old complete"
    assert not (tmp_path / "messages.html.partial").exists()
    assert index.iterators[0].closed


def test_iterator_failure_is_redacted_and_keeps_old_complete(tmp_path: Path) -> None:
    secret = "private-message-body"

    class FailingIterator(CloseTrackingIterator):
        def __next__(self):
            raise OSError(secret)

    class FailingIndex:
        def __init__(self):
            self.iterator = FailingIterator(())

        def iter_messages(self):
            return self.iterator

    complete = tmp_path / "messages.html"
    complete.write_text("old complete", "utf-8")
    index = FailingIndex()

    with pytest.raises(RuntimeError, match="^HTML export failed$") as raised:
        export_html(index, tmp_path, {})

    assert secret not in str(raised.value)
    assert complete.read_text("utf-8") == "old complete"
    assert not (tmp_path / "messages.html.partial").exists()
    assert index.iterator.closed


def test_nonfinite_or_unserializable_metadata_never_replaces_old_complete(
    tmp_path: Path,
) -> None:
    complete = tmp_path / "messages.html"
    complete.write_text("old complete", "utf-8")

    for bad in (float("nan"), object()):
        with pytest.raises(RuntimeError, match="^HTML export failed$"):
            export_html(StreamingIndex([record("id", "body")]), tmp_path, {"bad": bad})
        assert complete.read_text("utf-8") == "old complete"
        assert not (tmp_path / "messages.html.partial").exists()
