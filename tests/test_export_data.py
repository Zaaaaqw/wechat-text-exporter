from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import threading

import pytest

import wtx.export_common as export_common_module
from wtx.domain import ConversationType, MessageRecord
from wtx.export_csv import CSV_FIELDS, export_csv, restore_csv_value
from wtx.export_json import JSON_FIELDS, export_json
from wtx.pipeline import PipelineCancelled, _publication_lock


TZ8 = timezone(timedelta(hours=8))

# Design spec sections 2.1 and 5.6 approve these eight model/export fields.
# Task 10's phrase "nine fields" is a typo; no unapproved synthetic column is added.
APPROVED_FIELDS = (
    "conversation_id",
    "conversation_name",
    "conversation_type",
    "sender_id",
    "sender_name",
    "sent_at",
    "content",
    "message_id",
)


def record(
    message_id: str,
    content: str,
    *,
    conversation_name: str = "项目, \"测试\"群",
    sender_name: str = "小明😀",
) -> MessageRecord:
    return MessageRecord(
        conversation_id="room@chatroom",
        conversation_name=conversation_name,
        conversation_type=ConversationType.GROUP,
        sender_id="wxid_sender",
        sender_name=sender_name,
        sent_at=datetime(2026, 9, 9, 4, 30, 1, 123456, tzinfo=timezone.utc),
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


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        rows = [
            {key: restore_csv_value(value) for key, value in row.items()}
            for row in reader
        ]
        return list(reader.fieldnames or ()), rows


def identities(rows: list[dict[str, str]]) -> list[tuple[str, ...]]:
    """Compare complete records so empty message IDs do not collapse in a set."""

    return [tuple(row[field] for field in APPROVED_FIELDS) for row in rows]


def test_streamed_csv_and_json_round_trip_identical_records(tmp_path: Path) -> None:
    rows = [
        record("", "第一行,\"引用\"\r\n第二行 <b>原样正文</b> 中文😀"),
        record("id-2", "普通消息", conversation_name="单聊", sender_name="张三"),
    ]
    index = StreamingIndex(rows)
    metadata = {"account": "当前账号", "note": "中文😀"}

    csv_path = export_csv(index, tmp_path)
    json_path = export_json(index, tmp_path, metadata)

    assert csv_path == tmp_path / "messages.csv"
    assert json_path == tmp_path / "messages.json"
    assert csv_path.read_bytes().startswith(b"\xef\xbb\xbf")
    assert b"\r\n" in csv_path.read_bytes()
    header, csv_rows = read_csv(csv_path)
    document = json.loads(json_path.read_text("utf-8"))
    assert header == list(APPROVED_FIELDS)
    assert tuple(document) == ("metadata", "messages")
    assert document["metadata"] == metadata
    assert tuple(document["messages"][0]) == APPROVED_FIELDS
    assert CSV_FIELDS == JSON_FIELDS == APPROVED_FIELDS
    assert "中文😀" in json_path.read_text("utf-8")
    assert "\\u4e2d" not in json_path.read_text("utf-8")
    assert all(row["sent_at"].endswith("+08:00") for row in csv_rows)
    assert all(row["sent_at"].endswith("+08:00") for row in document["messages"])
    assert identities(csv_rows) == identities(document["messages"])
    assert csv_rows[0]["content"] == rows[0].content
    assert index.calls == 2
    assert all(iterator.closed for iterator in index.iterators)


@pytest.mark.parametrize(
    "value",
    [
        "=1+1",
        "+SUM(A1:A2)",
        "-2+3",
        "@cmd",
        " =1+1",
        "\t+1",
        "\tSUM(A1:A2)",
        "\r=1+1",
        "\n@cmd",
        " \t-1",
        " \t\r\n =1+1",
        "'already literal",
        "'=literal-looking text",
    ],
)
def test_csv_neutralizes_formula_triggers_and_restores_exact_text(
    tmp_path: Path, value: str
) -> None:
    path = export_csv(StreamingIndex([record("id", value)]), tmp_path)
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        raw = next(csv.DictReader(source))["content"]

    assert raw.startswith("'")
    assert restore_csv_value(raw) == value


def test_csv_preserves_safe_multiline_text_without_formula_marker(
    tmp_path: Path,
) -> None:
    value = "ordinary first line\r\n=second line is text"
    path = export_csv(StreamingIndex([record("id", value)]), tmp_path)
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        raw = next(csv.DictReader(source))["content"]

    assert not raw.startswith("'")
    assert restore_csv_value(raw) == value


def test_rfc4180_csv_uses_crlf_and_quotes_special_fields(tmp_path: Path) -> None:
    path = export_csv(StreamingIndex([record("id", 'a,"b"\r\nc')]), tmp_path)
    data = path.read_bytes()[3:]
    assert b"\n" not in data.replace(b"\r\n", b"")
    assert b'"a,""b""\r\nc"' in data


@pytest.mark.parametrize("kind", ["csv", "json"])
def test_cancel_cleans_only_owned_partial_and_preserves_old_complete(
    tmp_path: Path, kind: str
) -> None:
    complete = tmp_path / f"messages.{kind}"
    complete.write_text("old complete", "utf-8")
    calls = 0

    def cancel() -> bool:
        nonlocal calls
        calls += 1
        # The shared publication lock checks three acquisition boundaries;
        # cancel as the streaming writer reaches its first record.
        return calls >= 4

    index = StreamingIndex([record("private-id", "private body")])
    with pytest.raises(PipelineCancelled):
        if kind == "csv":
            export_csv(index, tmp_path, cancel_requested=cancel)
        else:
            export_json(index, tmp_path, {}, cancel_requested=cancel)

    assert complete.read_text("utf-8") == "old complete"
    assert not (tmp_path / f"messages.{kind}.partial").exists()
    assert index.iterators[0].closed


@pytest.mark.parametrize("kind", ["csv", "json"])
def test_iterator_failure_is_redacted_closes_iterator_and_keeps_old_output(
    tmp_path: Path, kind: str
) -> None:
    secret = "private-message-body"

    class FailingIterator(CloseTrackingIterator):
        def __next__(self):
            raise OSError(secret)

    class FailingIndex:
        def __init__(self):
            self.iterator = FailingIterator(())

        def iter_messages(self):
            return self.iterator

    complete = tmp_path / f"messages.{kind}"
    complete.write_text("old complete", "utf-8")
    index = FailingIndex()
    with pytest.raises(RuntimeError) as raised:
        if kind == "csv":
            export_csv(index, tmp_path)
        else:
            export_json(index, tmp_path, {})

    assert secret not in str(raised.value)
    assert complete.read_text("utf-8") == "old complete"
    assert not (tmp_path / f"messages.{kind}.partial").exists()
    assert index.iterator.closed


def test_rejects_reparse_output_root(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "linked"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlinks unavailable")

    with pytest.raises(ValueError, match="output root"):
        export_csv(StreamingIndex([]), link)
    assert not (real / "messages.csv").exists()


def test_success_atomically_replaces_previous_complete_files(tmp_path: Path) -> None:
    (tmp_path / "messages.csv").write_text("old csv", "utf-8")
    (tmp_path / "messages.json").write_text("old json", "utf-8")
    rows = [record("new", "new body")]

    export_csv(StreamingIndex(rows), tmp_path)
    export_json(StreamingIndex(rows), tmp_path, {"version": 1})

    assert "old csv" not in (tmp_path / "messages.csv").read_text("utf-8-sig")
    assert json.loads((tmp_path / "messages.json").read_text("utf-8"))["messages"][0][
        "message_id"
    ] == "new"
    assert not list(tmp_path.glob("*.partial"))


def test_regular_single_link_stale_partial_is_removed_before_retry(
    tmp_path: Path,
) -> None:
    partial = tmp_path / "messages.csv.partial"
    partial.write_text("stale private data", "utf-8")

    if os.name != "nt":
        with pytest.raises(RuntimeError, match="stale partial cleanup failed") as raised:
            export_csv(StreamingIndex([record("fresh", "fresh body")]), tmp_path)
        residue = raised.value.cleanup_failures
        assert len(residue) == 1
        assert residue[0].startswith(f".{partial.name}.")
        assert (tmp_path / residue[0]).read_text("utf-8") == "stale private data"
        assert not partial.exists()
        assert not (tmp_path / "messages.csv").exists()
        return

    export_csv(StreamingIndex([record("fresh", "fresh body")]), tmp_path)

    assert not partial.exists()
    _, rows = read_csv(tmp_path / "messages.csv")
    assert rows[0]["message_id"] == "fresh"


def test_cancel_while_waiting_does_not_delete_another_publishers_partial(
    tmp_path: Path,
) -> None:
    entered = threading.Event()
    release = threading.Event()
    partial = tmp_path / "messages.csv.partial"

    def hold_publication() -> None:
        with _publication_lock(tmp_path):
            partial.write_text("other publisher", "utf-8")
            entered.set()
            release.wait(5)

    holder = threading.Thread(target=hold_publication)
    holder.start()
    assert entered.wait(2)
    try:
        with pytest.raises(PipelineCancelled):
            export_csv(
                StreamingIndex([record("id", "body")]),
                tmp_path,
                cancel_requested=lambda: True,
            )
        assert partial.read_text("utf-8") == "other publisher"
    finally:
        release.set()
        holder.join(2)
    assert not holder.is_alive()


def test_json_metadata_failure_closes_iterator_and_removes_partial(
    tmp_path: Path,
) -> None:
    index = StreamingIndex([record("id", "body")])

    with pytest.raises(RuntimeError, match="JSON export failed") as raised:
        export_json(index, tmp_path, {"bad": object()})

    assert "object at" not in str(raised.value)
    assert index.iterators[0].closed
    assert not (tmp_path / "messages.json.partial").exists()


def test_flush_and_fsync_happen_before_atomic_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    real_fsync = export_common_module.os.fsync
    real_replace = export_common_module._atomic_replace

    def fsync(descriptor: int) -> None:
        events.append("fsync")
        real_fsync(descriptor)

    def replace(source: Path, destination: Path) -> None:
        events.append("replace")
        assert source.read_bytes().startswith(b"\xef\xbb\xbf")
        real_replace(source, destination)

    monkeypatch.setattr(export_common_module.os, "fsync", fsync)
    monkeypatch.setattr(export_common_module, "_atomic_replace", replace)

    export_csv(StreamingIndex([record("id", "body")]), tmp_path)

    # The lock may also fsync through the shared os module; final export fsync
    # must nevertheless precede the one atomic replacement.
    assert events[-2:] == ["fsync", "replace"]


@pytest.mark.parametrize("kind", ["csv", "json"])
def test_cancel_set_by_export_fsync_never_replaces_old_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    # Existing valid lock avoids conflating its one-time initialization fsync
    # with the final export-file fsync under test.
    (tmp_path / ".pipeline.lock").write_bytes(b"\0")
    complete = tmp_path / f"messages.{kind}"
    complete.write_text("old complete", "utf-8")
    cancel = False
    real_fsync = export_common_module.os.fsync

    def fsync(descriptor: int) -> None:
        nonlocal cancel
        real_fsync(descriptor)
        cancel = True

    monkeypatch.setattr(export_common_module.os, "fsync", fsync)
    with pytest.raises(PipelineCancelled):
        if kind == "csv":
            export_csv(
                StreamingIndex([record("new", "new body")]),
                tmp_path,
                cancel_requested=lambda: cancel,
            )
        else:
            export_json(
                StreamingIndex([record("new", "new body")]),
                tmp_path,
                {},
                cancel_requested=lambda: cancel,
            )

    assert complete.read_text("utf-8") == "old complete"
    assert not (tmp_path / f"messages.{kind}.partial").exists()


@pytest.mark.parametrize("kind", ["csv", "json"])
def test_preexisting_hardlinked_partial_is_rejected_without_touching_victim(
    tmp_path: Path, kind: str
) -> None:
    victim = tmp_path / "external-victim.txt"
    victim_bytes = b"external mode and bytes must stay unchanged"
    victim.write_bytes(victim_bytes)
    partial = tmp_path / f"messages.{kind}.partial"
    os.link(victim, partial)
    os.chmod(victim, stat.S_IREAD)
    original_mode = stat.S_IMODE(victim.stat().st_mode)
    try:
        with pytest.raises(RuntimeError, match="stale partial cleanup failed") as raised:
            if kind == "csv":
                export_csv(StreamingIndex([record("id", "body")]), tmp_path)
            else:
                export_json(StreamingIndex([record("id", "body")]), tmp_path, {})

        assert raised.value.cleanup_failures == (partial.name,)
        assert victim.read_bytes() == victim_bytes
        assert partial.read_bytes() == victim_bytes
        assert stat.S_IMODE(victim.stat().st_mode) == original_mode
        assert victim.stat().st_nlink == 2
    finally:
        os.chmod(victim, stat.S_IREAD | stat.S_IWRITE)


def test_stale_partial_delete_failure_has_fixed_error_and_residue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    partial = tmp_path / "messages.csv.partial"
    partial.write_text("stale private data", "utf-8")
    monkeypatch.setattr(
        export_common_module,
        "_delete_pipeline_file",
        lambda _path: partial.name,
    )

    with pytest.raises(RuntimeError, match="^CSV stale partial cleanup failed$") as raised:
        export_csv(StreamingIndex([record("id", "body")]), tmp_path)

    assert raised.value.cleanup_failures == (partial.name,)
    assert partial.read_text("utf-8") == "stale private data"


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_json_rejects_nonfinite_metadata_and_preserves_old_complete(
    tmp_path: Path, value: float
) -> None:
    complete = tmp_path / "messages.json"
    complete.write_text("old complete", "utf-8")

    with pytest.raises(RuntimeError, match="JSON export failed"):
        export_json(
            StreamingIndex([record("id", "body")]),
            tmp_path,
            {"nonfinite": value},
        )

    assert complete.read_text("utf-8") == "old complete"
    assert not (tmp_path / "messages.json.partial").exists()


def test_every_json_dump_disallows_nonfinite_numbers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []
    real_dump = json.dump

    def checked_dump(value, target, **kwargs):
        assert kwargs["allow_nan"] is False
        calls.append(value)
        return real_dump(value, target, **kwargs)

    monkeypatch.setattr("wtx.export_json.json.dump", checked_dump)
    export_json(StreamingIndex([record("id", "body")]), tmp_path, {"ok": 1})
    assert len(calls) == 2
