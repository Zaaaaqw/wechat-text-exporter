from __future__ import annotations

import ctypes
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading

import pytest

from wtx.domain import ConversationType, MessageRecord
import wtx.pipeline as pipeline_module
from wtx.pipeline import (
    CHECKPOINT_VERSION,
    INDEX_SCHEMA_VERSION,
    CheckpointError,
    InputIdentity,
    InvalidPhaseTransition,
    MessagePipeline,
    PipelineCancelled,
    PipelineCleanupError,
    PipelinePhase,
    _publication_lock,
    _windows_move_file_ex,
)


TZ8 = timezone(timedelta(hours=8))


def record(
    message_id: str,
    *,
    second: int = 0,
    conversation_id: str = "chat-a",
    content: str = "hello",
) -> MessageRecord:
    return MessageRecord(
        conversation_id=conversation_id,
        conversation_name="Conversation",
        conversation_type=ConversationType.DIRECT,
        sender_id="sender",
        sender_name="Sender",
        sent_at=datetime(2026, 1, 2, 3, 4, second, tzinfo=TZ8),
        content=content,
        message_id=message_id,
    )


def identity(token: str = "a") -> InputIdentity:
    return InputIdentity(
        application_version="4.1.13.63",
        adapter_version="wechat-4.1.13.63-v1",
        snapshot_hashes=(("message_0.db", token * 64),),
    )


def prepared_pipeline(root: Path, token: str = "a") -> MessagePipeline:
    pipeline = MessagePipeline(root, identity(token))
    pipeline.initialize()
    pipeline.advance(PipelinePhase.ACCESS_READY)
    pipeline.advance(PipelinePhase.SNAPSHOT_READY)
    pipeline.advance(PipelinePhase.DECODED)
    return pipeline


def test_stable_order_and_global_exact_message_id_dedup(tmp_path: Path) -> None:
    pipeline = prepared_pipeline(tmp_path)
    index = pipeline.normalize(
        iter(
            [
                record("z", second=2),
                record("same", second=1, conversation_id="chat-z", content="first"),
                record("same", second=9, conversation_id="chat-a", content="duplicate"),
                record("b", second=1, conversation_id="chat-z"),
                record("a", second=1, conversation_id="chat-b"),
                record("a2", second=1, conversation_id="chat-a"),
            ]
        )
    )

    rows = list(index.iter_messages(batch_size=2))
    assert [(r.sent_at.second, r.message_id, r.conversation_id) for r in rows] == [
        (1, "a", "chat-b"),
        (1, "a2", "chat-a"),
        (1, "b", "chat-z"),
        (1, "same", "chat-z"),
        (2, "z", "chat-a"),
    ]
    assert rows[3].content == "first"
    index.close()


def test_empty_ids_use_stable_canonical_fingerprint(tmp_path: Path) -> None:
    pipeline = prepared_pipeline(tmp_path)
    same = record("", content="same")
    different = record("", content="different")
    index = pipeline.normalize(iter([same, same, different]))

    rows = list(index.iter_messages())
    first_order = [r.content for r in rows]
    assert set(first_order) == {"different", "same"}
    keys = index.connection.execute(
        "SELECT message_key FROM messages ORDER BY message_key"
    ).fetchall()
    assert all(key[0].startswith("fp:") and len(key[0]) == 67 for key in keys)
    expected = [key[0] for key in keys]
    index.close()

    # Rebuilding in another directory must not depend on Python's randomized hash().
    other = prepared_pipeline(tmp_path / "other")
    other_index = other.normalize(iter([same, different]))
    actual = [
        row[0]
        for row in other_index.connection.execute(
            "SELECT message_key FROM messages ORDER BY message_key"
        )
    ]
    assert actual == expected
    assert [r.content for r in other_index.iter_messages()] == first_order
    other_index.close()


def test_sqlite_has_unique_key_sort_index_and_5000_record_transactions(
    tmp_path: Path,
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    records = (record(str(i), second=i % 60) for i in range(10_001))
    index = pipeline.normalize(records)
    assert index.count == 10_001
    schema = index.connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='messages'"
    ).fetchone()[0]
    assert "message_key TEXT PRIMARY KEY" in schema
    indexes = {
        row[1]: tuple(
            item[2]
            for item in index.connection.execute(f"PRAGMA index_info('{row[1]}')")
        )
        for row in index.connection.execute("PRAGMA index_list('messages')")
    }
    assert ("sent_at", "message_id", "conversation_id") in indexes.values()
    assert index.committed_batches == 3
    index.close()


def test_phases_are_monotonic_and_checkpoint_is_atomic_identity_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = MessagePipeline(tmp_path, identity())
    pipeline.initialize()
    pipeline.advance(PipelinePhase.ACCESS_READY)
    with pytest.raises(InvalidPhaseTransition):
        pipeline.advance(PipelinePhase.DISCOVERED)
    with pytest.raises(InvalidPhaseTransition):
        pipeline.advance(PipelinePhase.DECODED)

    checkpoint = json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))
    assert checkpoint["checkpoint_version"] == CHECKPOINT_VERSION
    assert checkpoint["phase"] == "ACCESS_READY"
    assert checkpoint["input_identity"]["application_version"] == "4.1.13.63"
    assert checkpoint["input_identity_digest"] == identity().digest()
    assert not list(tmp_path.glob(".checkpoint.json.*.tmp"))

    with pytest.raises(CheckpointError, match="input identity"):
        MessagePipeline(tmp_path, identity("b"))


def test_resume_from_parsed_validates_and_skips_parser(tmp_path: Path) -> None:
    first = prepared_pipeline(tmp_path)
    built = first.normalize(iter([record("1"), record("2")]))
    built.close()

    resumed = MessagePipeline(tmp_path, identity())
    called = False

    def parser():
        nonlocal called
        called = True
        yield record("unexpected")

    index = resumed.normalize(parser())
    assert called is False
    assert [row.message_id for row in index.iter_messages()] == ["1", "2"]
    index.close()


@pytest.mark.parametrize("corruption", ["bytes", "schema", "metadata"])
def test_resume_rejects_corrupt_or_wrong_identity_index(
    tmp_path: Path, corruption: str
) -> None:
    first = prepared_pipeline(tmp_path)
    index = first.normalize(iter([record("1")]))
    index_path = index.path
    index.close()

    if corruption == "bytes":
        index_path.write_bytes(b"not sqlite")
    else:
        connection = sqlite3.connect(index_path)
        if corruption == "schema":
            connection.execute("DROP INDEX messages_sort")
        else:
            connection.execute(
                "UPDATE metadata SET value='wrong' WHERE key='input_identity_digest'"
            )
        connection.commit()
        connection.close()
        # Keep checkpoint hash aligned, proving DB validation is independent.
        data = json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))
        data["index_sha256"] = hashlib.sha256(index_path.read_bytes()).hexdigest()
        (tmp_path / "checkpoint.json").write_text(json.dumps(data), "utf-8")

    with pytest.raises(CheckpointError):
        MessagePipeline(tmp_path, identity())


def test_cancel_rolls_back_current_batch_keeps_restartable_state_and_cleans_owned_outputs(
    tmp_path: Path,
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    owned = tmp_path / "messages.json.partial"
    owned.write_text("partial", "utf-8")
    unrelated = tmp_path / "keep.partial"
    unrelated.write_text("keep", "utf-8")
    outside = tmp_path.parent / "outside.partial"
    outside.write_text("outside", "utf-8")
    seen = 0

    def cancelled() -> bool:
        nonlocal seen
        seen += 1
        return seen > 5_002

    with pytest.raises(PipelineCancelled):
        pipeline.normalize(
            (record(str(i)) for i in range(6_000)),
            cancel_requested=cancelled,
            owned_partial_outputs=[owned],
        )

    assert not owned.exists()
    assert unrelated.read_text("utf-8") == "keep"
    assert outside.read_text("utf-8") == "outside"
    checkpoint = json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))
    assert checkpoint["phase"] == "DECODED"
    assert "index_sha256" not in checkpoint
    assert not (tmp_path / "normalized.sqlite3").exists()
    assert not list(tmp_path.glob(".normalized.sqlite3.*.tmp*"))


def test_rejects_paths_outside_working_root_and_closes_connections(tmp_path: Path) -> None:
    pipeline = prepared_pipeline(tmp_path / "root")
    outside = tmp_path / "outside.partial"
    outside.write_text("do not delete", "utf-8")
    with pytest.raises(ValueError, match="working root"):
        pipeline.normalize(
            iter([record("1")]),
            cancel_requested=lambda: True,
            owned_partial_outputs=[outside],
        )
    assert outside.exists()


def test_initial_cancel_checks_before_consuming_and_accepts_relative_owned_path(
    tmp_path: Path,
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    (tmp_path / "messages.json.partial").write_text("partial", "utf-8")
    consumed = False

    def records():
        nonlocal consumed
        consumed = True
        yield record("1")

    with pytest.raises(PipelineCancelled):
        pipeline.normalize(
            records(),
            cancel_requested=lambda: True,
            owned_partial_outputs=["messages.json.partial"],
        )
    assert consumed is False
    assert not (tmp_path / "messages.json.partial").exists()


def test_cancel_then_parser_error_then_third_attempt_succeeds(tmp_path: Path) -> None:
    first = prepared_pipeline(tmp_path)
    checks = 0

    def cancelled() -> bool:
        nonlocal checks
        checks += 1
        return checks > 5_002

    with pytest.raises(PipelineCancelled):
        first.normalize(
            (record(str(i)) for i in range(6_000)), cancel_requested=cancelled
        )
    assert not list(tmp_path.glob(".normalized.sqlite3.*.tmp*"))

    second = MessagePipeline(tmp_path, identity())

    def broken_parser():
        yield record("one")
        raise RuntimeError("synthetic parser error")

    with pytest.raises(RuntimeError, match="synthetic parser error"):
        second.normalize(broken_parser())
    assert not list(tmp_path.glob(".normalized.sqlite3.*.tmp*"))

    third = MessagePipeline(tmp_path, identity())
    index = third.normalize(iter([record("final")]))
    assert [item.message_id for item in index.iter_messages()] == ["final"]
    index.close()


def test_failed_rebuild_preserves_old_published_index_and_checkpoint(
    tmp_path: Path,
) -> None:
    first = prepared_pipeline(tmp_path)
    old = first.normalize(iter([record("old")]))
    old.close()
    checkpoint_path = tmp_path / "checkpoint.json"
    checkpoint = json.loads(checkpoint_path.read_text("utf-8"))
    checkpoint["phase"] = "DECODED"
    checkpoint_path.write_text(json.dumps(checkpoint), "utf-8")
    old_hash = hashlib.sha256((tmp_path / "normalized.sqlite3").read_bytes()).hexdigest()

    retry = MessagePipeline(tmp_path, identity())

    def broken():
        yield record("replacement")
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        retry.normalize(broken())
    assert hashlib.sha256(
        (tmp_path / "normalized.sqlite3").read_bytes()
    ).hexdigest() == old_hash
    assert json.loads(checkpoint_path.read_text("utf-8"))["index_sha256"] == old_hash
    assert not list(tmp_path.glob(".normalized.sqlite3.*.tmp*"))
    MessagePipeline(tmp_path, identity())


def test_interruption_after_index_replace_leaves_restartable_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    real_replace = pipeline_module._atomic_replace

    def replace_then_interrupt(source: Path, destination: Path) -> None:
        real_replace(source, destination)
        if Path(destination) == tmp_path / "normalized.sqlite3":
            raise KeyboardInterrupt("synthetic hard interruption")

    monkeypatch.setattr(pipeline_module, "_atomic_replace", replace_then_interrupt)
    with pytest.raises(KeyboardInterrupt, match="synthetic hard interruption"):
        pipeline.normalize(iter([record("interrupted")]))
    assert json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))[
        "phase"
    ] == "DECODED"
    assert not list(tmp_path.glob(".normalized.sqlite3.*.tmp*"))

    monkeypatch.undo()
    resumed = MessagePipeline(tmp_path, identity())
    replacement = resumed.normalize(iter([record("replacement")]))
    assert [item.message_id for item in replacement.iter_messages()] == [
        "replacement"
    ]
    replacement.close()


def test_checkpoint_records_schema_and_content_hash(tmp_path: Path) -> None:
    pipeline = prepared_pipeline(tmp_path)
    index = pipeline.normalize(iter([record("1")]))
    index.close()
    checkpoint = json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))
    assert checkpoint["index_schema_version"] == INDEX_SCHEMA_VERSION
    assert checkpoint["index_sha256"] == hashlib.sha256(
        (tmp_path / "normalized.sqlite3").read_bytes()
    ).hexdigest()
    assert checkpoint["index_record_count"] == 1


def test_parser_iterator_is_closed_on_success_cancel_failure_and_resume(
    tmp_path: Path,
) -> None:
    closed: list[str] = []

    class Stream:
        def __init__(self, label: str, failure: bool = False) -> None:
            self.label = label
            self.failure = failure
            self.position = 0

        def __iter__(self):
            return self

        def __next__(self):
            if self.position == 0:
                self.position += 1
                return record(self.label)
            if self.failure:
                raise RuntimeError(self.label)
            raise StopIteration

        def close(self):
            closed.append(self.label)

    def stream(label: str, failure: bool = False):
        return Stream(label, failure)

    success = prepared_pipeline(tmp_path / "success")
    success.normalize(stream("success")).close()

    cancelled = prepared_pipeline(tmp_path / "cancel")
    with pytest.raises(PipelineCancelled):
        cancelled.normalize(stream("cancel"), cancel_requested=lambda: True)

    failed = prepared_pipeline(tmp_path / "failed")
    with pytest.raises(RuntimeError, match="failed"):
        failed.normalize(stream("failed", failure=True))

    resumed = MessagePipeline(tmp_path / "success", identity())
    resumed.normalize(stream("resume-skipped")).close()
    assert closed == ["success", "cancel", "failed", "resume-skipped"]


@pytest.mark.parametrize(
    "candidate",
    ["checkpoint.json", "normalized.sqlite3", ".pipeline.lock", "other.partial"],
)
def test_owned_cleanup_only_accepts_whitelisted_export_partials(
    tmp_path: Path, candidate: str
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    target = tmp_path / candidate
    target.write_text("keep", "utf-8")
    with pytest.raises(ValueError):
        pipeline.normalize(iter(()), owned_partial_outputs=[candidate])
    assert target.read_text("utf-8") == "keep"


def test_owned_cleanup_rejects_symlink_without_deleting_target(tmp_path: Path) -> None:
    pipeline = prepared_pipeline(tmp_path / "root")
    target = tmp_path / "target.txt"
    target.write_text("keep", "utf-8")
    link = pipeline.root / "messages.json.partial"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlink privilege unavailable")
    with pytest.raises(ValueError, match="reparse|symbolic"):
        pipeline.normalize(iter(()), owned_partial_outputs=[link])
    assert target.read_text("utf-8") == "keep"
    assert link.is_symlink()


def test_schema_validation_rejects_changed_type_nullability_and_extra_index(
    tmp_path: Path,
) -> None:
    first = prepared_pipeline(tmp_path)
    index = first.normalize(iter([record("1")]))
    index.close()
    checkpoint = json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))
    checkpoint["phase"] = "DECODED"
    (tmp_path / "checkpoint.json").write_text(json.dumps(checkpoint), "utf-8")
    connection = sqlite3.connect(tmp_path / "normalized.sqlite3")
    connection.execute("CREATE INDEX extra_index ON messages(content)")
    connection.commit()
    connection.close()
    new_hash = hashlib.sha256((tmp_path / "normalized.sqlite3").read_bytes()).hexdigest()
    checkpoint["index_sha256"] = new_hash
    (tmp_path / "checkpoint.json").write_text(json.dumps(checkpoint), "utf-8")
    with pytest.raises(CheckpointError, match="schema"):
        MessagePipeline(tmp_path, identity())


def test_windows_replace_requests_replace_and_write_through_flags(tmp_path: Path) -> None:
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.write_text("new", "utf-8")
    calls = []

    class Kernel32:
        def MoveFileExW(self, old, new, flags):
            calls.append((old, new, flags))
            return 1

    _windows_move_file_ex(source, destination, Kernel32())
    assert calls[0][2] & 0x1
    assert calls[0][2] & 0x8


def test_two_publishers_choose_first_complete_index(tmp_path: Path) -> None:
    prepared_pipeline(tmp_path)
    first = MessagePipeline(tmp_path, identity())
    second = MessagePipeline(tmp_path, identity())
    barrier = threading.Barrier(2)
    outputs: list[list[str]] = []

    def run(pipeline: MessagePipeline, value: str) -> None:
        def rows():
            barrier.wait()
            yield record(value)

        result = pipeline.normalize(rows())
        outputs.append([item.message_id for item in result.iter_messages()])
        result.close()

    threads = [
        threading.Thread(target=run, args=(first, "one")),
        threading.Thread(target=run, args=(second, "two")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(outputs) == 2
    assert outputs[0] == outputs[1]
    MessagePipeline(tmp_path, identity())


def test_cancel_removes_readonly_owned_partial(tmp_path: Path) -> None:
    pipeline = prepared_pipeline(tmp_path)
    partial = tmp_path / "messages.json.partial"
    partial.write_text("partial", "utf-8")
    partial.chmod(stat.S_IREAD)
    try:
        with pytest.raises(PipelineCancelled) as raised:
            pipeline.normalize(
                iter(()),
                cancel_requested=lambda: True,
                owned_partial_outputs=[partial],
            )
        assert not partial.exists()
        if os.name == "nt":
            assert not hasattr(raised.value, "cleanup_failures")
        else:
            residue = raised.value.cleanup_failures
            assert len(residue) == 1
            assert residue[0].startswith(f".{partial.name}.")
            assert (tmp_path / residue[0]).read_text("utf-8") == "partial"
    finally:
        if partial.exists():
            partial.chmod(stat.S_IWRITE | stat.S_IREAD)


def test_cancel_refuses_hardlinked_owned_partial_without_touching_victim(
    tmp_path: Path,
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    victim = tmp_path / "external-victim.bin"
    victim_bytes = b"external bytes"
    victim.write_bytes(victim_bytes)
    partial = tmp_path / "messages.json.partial"
    os.link(victim, partial)
    os.chmod(victim, stat.S_IREAD)
    original_mode = stat.S_IMODE(victim.stat().st_mode)
    try:
        with pytest.raises(PipelineCancelled) as raised:
            pipeline.normalize(
                iter(()),
                cancel_requested=lambda: True,
                owned_partial_outputs=[partial],
            )
        assert raised.value.cleanup_failures == ("messages.json.partial",)
        assert victim.read_bytes() == victim_bytes
        assert partial.read_bytes() == victim_bytes
        assert stat.S_IMODE(victim.stat().st_mode) == original_mode
        assert victim.stat().st_nlink == 2
    finally:
        os.chmod(victim, stat.S_IREAD | stat.S_IWRITE)


def test_permanent_partial_delete_failure_is_programmatically_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    partial = tmp_path / "messages.json.partial"
    partial.write_text("partial", "utf-8")
    real_delete = pipeline_module._delete_pipeline_file
    monkeypatch.setattr(
        pipeline_module,
        "_delete_pipeline_file",
        lambda candidate, *args, **kwargs: (
            candidate.name
            if candidate == partial
            else real_delete(candidate, *args, **kwargs)
        ),
    )
    with pytest.raises(PipelineCancelled) as raised:
        pipeline.normalize(
            iter(()),
            cancel_requested=lambda: True,
            owned_partial_outputs=[partial],
        )
    assert raised.value.cleanup_failures == ("messages.json.partial",)
    assert partial.exists()


def test_cleanup_preserves_keyboard_interrupt_and_reports_rollback_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    real_connect = sqlite3.connect

    class ConnectionProxy:
        def __init__(self, connection):
            self.connection = connection

        def __getattr__(self, name):
            return getattr(self.connection, name)

        @property
        def in_transaction(self):
            return self.connection.in_transaction

        def execute(self, statement, parameters=()):
            if statement == "ROLLBACK":
                raise sqlite3.OperationalError("synthetic rollback failure")
            return self.connection.execute(statement, parameters)

        def close(self):
            self.connection.close()

    monkeypatch.setattr(
        sqlite3,
        "connect",
        lambda *args, **kwargs: ConnectionProxy(real_connect(*args, **kwargs)),
    )
    closed = False

    def interrupted():
        nonlocal closed
        try:
            yield record("one")
            raise KeyboardInterrupt("synthetic interrupt")
        finally:
            closed = True

    with pytest.raises(KeyboardInterrupt, match="synthetic interrupt") as raised:
        pipeline.normalize(interrupted())
    assert closed is True
    assert "sqlite:rollback" in raised.value.cleanup_failures
    assert not list(tmp_path.glob(".normalized.sqlite3.*.tmp*"))


def test_waiting_for_publication_lock_is_cancellable_and_releases_handle(
    tmp_path: Path,
) -> None:
    entered = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with _publication_lock(tmp_path):
            entered.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    assert entered.wait(2)
    with pytest.raises(PipelineCancelled, match="lock wait"):
        with _publication_lock(tmp_path, lambda: True):
            pass
    release.set()
    thread.join(2)
    with _publication_lock(tmp_path):
        pass


def test_immediate_lock_cancel_does_not_enter_critical_section(tmp_path: Path) -> None:
    entered = False
    with pytest.raises(PipelineCancelled, match="lock wait"):
        with _publication_lock(tmp_path, lambda: True):
            entered = True
    assert entered is False
    with _publication_lock(tmp_path):
        pass


def test_cancel_after_temp_validation_does_not_publish_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    validated = False
    real_validate = pipeline_module._validate_index

    def validate(*args, **kwargs):
        nonlocal validated
        result = real_validate(*args, **kwargs)
        if Path(args[0]).name.startswith(".normalized.sqlite3."):
            validated = True
        return result

    monkeypatch.setattr(pipeline_module, "_validate_index", validate)
    with pytest.raises(PipelineCancelled):
        pipeline.normalize(iter([record("not-published")]), cancel_requested=lambda: validated)
    checkpoint = json.loads((tmp_path / "checkpoint.json").read_text("utf-8"))
    assert checkpoint["phase"] == "DECODED"
    assert not (tmp_path / "normalized.sqlite3").exists()


def test_lock_initialization_fsync_error_is_stable_and_releases_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(pipeline_module.PipelineError, match="lock initialization failed"):
        with _publication_lock(tmp_path):
            pass
    monkeypatch.setattr(os, "fsync", real_fsync)
    with _publication_lock(tmp_path):
        pass


def test_lstat_cleanup_failure_preserves_interrupt_and_cleans_other_partials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    first = tmp_path / "messages.json.partial"
    second = tmp_path / "messages.csv.partial"
    first.write_text("one", "utf-8")
    second.write_text("two", "utf-8")
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        candidate = Path(path)
        if candidate.name.startswith(".normalized.sqlite3."):
            raise PermissionError("synthetic lstat failure")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)

    def interrupted():
        yield record("one")
        raise KeyboardInterrupt("preserve me")

    with pytest.raises(KeyboardInterrupt, match="preserve me") as raised:
        pipeline.normalize(interrupted(), owned_partial_outputs=[first, second])
    assert not first.exists()
    assert not second.exists()
    assert any(
        name.startswith(".normalized.sqlite3.")
        for name in raised.value.cleanup_failures
    )


@pytest.mark.parametrize("cancel_on_call", [2, 3])
def test_publication_lock_checks_cancel_at_each_acquisition_boundary(
    tmp_path: Path, cancel_on_call: int
) -> None:
    checks = 0

    def cancelled() -> bool:
        nonlocal checks
        checks += 1
        return checks == cancel_on_call

    with pytest.raises(PipelineCancelled, match="lock wait"):
        with _publication_lock(tmp_path, cancelled):
            pytest.fail("cancelled lock entered its critical section")

    with _publication_lock(tmp_path):
        pass


def test_publication_lock_wait_checks_cancel_after_thread_contention(
    tmp_path: Path,
) -> None:
    entered = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with _publication_lock(tmp_path):
            entered.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    assert entered.wait(2)
    checks = 0

    def cancelled() -> bool:
        nonlocal checks
        checks += 1
        return checks > 1

    try:
        with pytest.raises(PipelineCancelled, match="lock wait"):
            with _publication_lock(tmp_path, cancelled):
                pytest.fail("contended cancelled lock entered its critical section")
    finally:
        release.set()
        thread.join(2)
    assert not thread.is_alive()


@pytest.mark.parametrize("failure", ["open", "fstat", "seek", "write", "fsync"])
def test_lock_initialization_errors_are_stable_path_free_and_close_handles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    lock_path = tmp_path / ".pipeline.lock"
    private_detail = r"D:\private-account\lock"
    real_open = os.open
    real_fstat = os.fstat
    real_lseek = os.lseek
    real_write = os.write
    real_fsync = os.fsync
    real_close = os.close
    opened: list[int] = []
    closed: list[int] = []

    def open_lock(path, flags, *args, **kwargs):
        if Path(path) == lock_path and failure == "open":
            raise PermissionError(private_detail)
        descriptor = real_open(path, flags, *args, **kwargs)
        if Path(path) == lock_path:
            opened.append(descriptor)
        return descriptor

    def fstat(descriptor: int):
        if failure == "fstat" and descriptor in opened:
            raise OSError(private_detail)
        return real_fstat(descriptor)

    def lseek(descriptor: int, offset: int, origin: int) -> int:
        if failure == "seek" and descriptor in opened:
            raise OSError(private_detail)
        return real_lseek(descriptor, offset, origin)

    def write(descriptor: int, value: bytes) -> int:
        if failure == "write" and descriptor in opened:
            raise OSError(private_detail)
        return real_write(descriptor, value)

    def fsync(descriptor: int) -> None:
        if failure == "fsync" and descriptor in opened:
            raise OSError(private_detail)
        real_fsync(descriptor)

    def close(descriptor: int) -> None:
        real_close(descriptor)
        if descriptor in opened:
            closed.append(descriptor)

    monkeypatch.setattr(os, "open", open_lock)
    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr(os, "lseek", lseek)
    monkeypatch.setattr(os, "write", write)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "close", close)
    expected = {
        "open": "lock open failed",
        "fstat": "lock identity inspection failed",
        "seek": "lock initialization failed",
        "write": "lock initialization failed",
        "fsync": "lock initialization failed",
    }[failure]
    with pytest.raises(pipeline_module.PipelineError, match=expected) as raised:
        with _publication_lock(tmp_path):
            pass
    assert private_detail not in str(raised.value)
    assert closed == ([] if failure == "open" else opened)

    monkeypatch.undo()
    with _publication_lock(tmp_path):
        pass


@pytest.mark.parametrize("reparse_result", [True, PermissionError("private path")])
def test_lock_reparse_failures_are_stable_and_do_not_poison_future_locks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reparse_result: bool | PermissionError,
) -> None:
    def inspect(_path: Path) -> bool:
        if isinstance(reparse_result, BaseException):
            raise reparse_result
        return reparse_result

    monkeypatch.setattr(pipeline_module, "_is_reparse", inspect)
    expected = "reparse point" if reparse_result is True else "inspection failed"
    with pytest.raises(pipeline_module.PipelineError, match=expected) as raised:
        with _publication_lock(tmp_path):
            pass
    assert "private path" not in str(raised.value)

    monkeypatch.undo()
    with _publication_lock(tmp_path):
        pass


def test_noncontention_locking_error_and_wait_error_are_stable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import msvcrt

    real_locking = msvcrt.locking
    real_sleep = pipeline_module.time.sleep

    def invalid_lock(_descriptor: int, mode: int, _size: int) -> None:
        if mode == msvcrt.LK_NBLCK:
            raise OSError(errno.EIO, r"D:\private-account\lock")
        raise AssertionError("unlock must not run after failed acquisition")

    monkeypatch.setattr(msvcrt, "locking", invalid_lock)
    with pytest.raises(
        pipeline_module.PipelineError, match="lock acquisition failed"
    ) as raised:
        with _publication_lock(tmp_path):
            pass
    assert "private-account" not in str(raised.value)

    def busy_lock(_descriptor: int, mode: int, _size: int) -> None:
        if mode == msvcrt.LK_NBLCK:
            raise OSError(errno.EACCES, "busy")
        raise AssertionError("unlock must not run after failed acquisition")

    monkeypatch.setattr(msvcrt, "locking", busy_lock)
    monkeypatch.setattr(
        pipeline_module.time,
        "sleep",
        lambda _seconds: (_ for _ in ()).throw(OSError("private wait detail")),
    )
    with pytest.raises(
        pipeline_module.PipelineError, match="lock wait failed"
    ) as raised:
        with _publication_lock(tmp_path):
            pass
    assert "private wait detail" not in str(raised.value)

    monkeypatch.setattr(msvcrt, "locking", real_locking)
    monkeypatch.setattr(pipeline_module.time, "sleep", real_sleep)
    with _publication_lock(tmp_path):
        pass


def test_unlock_and_handle_close_errors_do_not_leak_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import msvcrt

    real_locking = msvcrt.locking
    real_open = os.open
    real_close = os.close
    lock_descriptor = None

    def open_lock(path, flags, *args, **kwargs):
        nonlocal lock_descriptor
        descriptor = real_open(path, flags, *args, **kwargs)
        if Path(path) == tmp_path / ".pipeline.lock":
            lock_descriptor = descriptor
        return descriptor

    def close_with_error(descriptor: int) -> None:
        real_close(descriptor)
        if descriptor == lock_descriptor:
            raise OSError("synthetic close error")

    def fail_unlock(descriptor: int, mode: int, size: int) -> None:
        if mode == msvcrt.LK_UNLCK:
            raise OSError(errno.EIO, "synthetic unlock error")
        real_locking(descriptor, mode, size)

    monkeypatch.setattr(os, "open", open_lock)
    monkeypatch.setattr(os, "close", close_with_error)
    monkeypatch.setattr(msvcrt, "locking", fail_unlock)
    with _publication_lock(tmp_path):
        pass
    assert lock_descriptor is not None
    with pytest.raises(OSError):
        os.fstat(lock_descriptor)

    monkeypatch.undo()
    with _publication_lock(tmp_path):
        pass


def test_publication_lock_rejects_hardlink_without_touching_victim(
    tmp_path: Path,
) -> None:
    victim = tmp_path / "external-victim.bin"
    victim_bytes = b"external bytes must stay exact"
    victim.write_bytes(victim_bytes)
    lock_path = tmp_path / ".pipeline.lock"
    os.link(victim, lock_path)

    with pytest.raises(pipeline_module.PipelineError, match="lock identity"):
        with _publication_lock(tmp_path):
            pytest.fail("hard-linked lock entered its critical section")

    assert victim.read_bytes() == victim_bytes
    assert lock_path.read_bytes() == victim_bytes


def test_publication_lock_does_not_modify_existing_regular_lock(
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / ".pipeline.lock"
    original = b"pre-existing lock bytes"
    lock_path.write_bytes(original)

    with _publication_lock(tmp_path):
        pass

    assert lock_path.read_bytes() == original


def test_publication_lock_rejects_check_then_open_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / ".pipeline.lock"
    replacement = tmp_path / "replacement.lock"
    lock_path.write_bytes(b"original lock")
    replacement.write_bytes(b"replacement lock")
    real_open = os.open
    swapped = False

    def swap_before_existing_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if (
            Path(path) == lock_path
            and not swapped
            and not flags & os.O_EXCL
        ):
            swapped = True
            lock_path.unlink()
            replacement.replace(lock_path)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap_before_existing_open)
    with pytest.raises(pipeline_module.PipelineError, match="lock identity"):
        with _publication_lock(tmp_path):
            pytest.fail("replaced lock entered its critical section")

    assert swapped is True
    assert lock_path.read_bytes() == b"replacement lock"


def test_cancel_after_publication_starts_completes_index_checkpoint_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    real_replace = pipeline_module._atomic_replace
    publication_started = False

    def replace(source: Path, destination: Path) -> None:
        nonlocal publication_started
        real_replace(source, destination)
        if destination == pipeline.index_path:
            publication_started = True

    monkeypatch.setattr(pipeline_module, "_atomic_replace", replace)
    index = pipeline.normalize(
        iter([record("published")]),
        cancel_requested=lambda: publication_started,
    )
    try:
        assert [item.message_id for item in index.iter_messages()] == ["published"]
    finally:
        index.close()
    assert pipeline.phase is PipelinePhase.PARSED
    MessagePipeline(tmp_path, identity())


@pytest.mark.skipif(os.name != "nt", reason="Windows API failure regression")
def test_windows_delete_api_load_failure_returns_residue_without_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "messages.json.partial"
    original = b"partial stays exact"
    target.write_bytes(original)
    monkeypatch.setattr(
        pipeline_module.ctypes,
        "WinDLL",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("private path")),
    )
    assert pipeline_module._delete_pipeline_file(target) == target.name
    assert target.read_bytes() == original


@pytest.mark.skipif(os.name != "nt", reason="Windows legacy API regression")
def test_windows_delete_falls_back_to_legacy_on_same_verified_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "messages.json.partial"
    original = b"partial stays when stub does not delete"
    target.write_bytes(original)
    identity = pipeline_module._stat_identity(os.lstat(target))
    information_classes: list[int] = []

    class Function:
        def __init__(self, implementation):
            self.implementation = implementation

        def __call__(self, *args):
            return self.implementation(*args)

    def get_information(_handle, pointer) -> int:
        information = ctypes.cast(
            pointer,
            ctypes.POINTER(pipeline_module._WindowsHandleInformation),
        ).contents
        information.attributes = 0x80
        information.volume_serial = identity[0]
        information.number_of_links = 1
        information.file_index_high = identity[1] >> 32
        information.file_index_low = identity[1] & 0xFFFFFFFF
        return 1

    def set_information(_handle, information_class, _pointer, _size) -> int:
        information_classes.append(information_class)
        return int(information_class == 4)

    class Kernel32:
        CreateFileW = Function(lambda *_args: 123)
        GetFileInformationByHandle = Function(get_information)
        SetFileInformationByHandle = Function(set_information)
        CloseHandle = Function(lambda _handle: 1)

    monkeypatch.setattr(
        pipeline_module.ctypes,
        "WinDLL",
        lambda *_args, **_kwargs: Kernel32(),
    )

    assert pipeline_module._delete_pipeline_file(target) == target.name
    assert information_classes == [21, 4]
    assert target.read_bytes() == original

    Kernel32.CreateFileW = Function(lambda *_args: ctypes.c_void_p(-1).value)
    assert pipeline_module._delete_pipeline_file(target) == target.name
    assert target.read_bytes() == original


def test_quarantine_delete_retains_verified_object_as_precise_residue(
    tmp_path: Path,
) -> None:
    target = tmp_path / "messages.json.partial"
    original = b"verified stale partial"
    target.write_bytes(original)

    residue = pipeline_module._quarantine_delete_pipeline_file(
        target, None, None
    )

    assert residue is not None
    assert residue != target.name
    assert residue.startswith(f".{target.name}.")
    assert residue.endswith(".delete")
    assert not target.exists()
    assert (tmp_path / residue).read_bytes() == original


def test_quarantine_delete_race_preserves_replacement_and_original(
    tmp_path: Path,
) -> None:
    target = tmp_path / "messages.json.partial"
    detached = tmp_path / "detached-original.partial"
    replacement = tmp_path / "external-replacement.bin"
    original_bytes = b"verified stale partial"
    replacement_bytes = b"replacement must remain"
    target.write_bytes(original_bytes)
    replacement.write_bytes(replacement_bytes)

    def swap_after_quarantine_validation() -> None:
        quarantine = next(tmp_path.glob(f".{target.name}.*.delete"))
        quarantine.replace(detached)
        replacement.replace(quarantine)

    residue = pipeline_module._quarantine_delete_pipeline_file(
        target, None, swap_after_quarantine_validation
    )

    assert residue is not None
    assert not target.exists()
    assert detached.read_bytes() == original_bytes
    assert (tmp_path / residue).read_bytes() == replacement_bytes


def test_quarantine_delete_rejects_check_then_rename_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "messages.json.partial"
    replacement = tmp_path / "external-replacement.bin"
    target.write_bytes(b"owned partial")
    replacement_bytes = b"external replacement"
    replacement.write_bytes(replacement_bytes)
    real_rename = os.rename
    swapped = False

    def swap_before_rename(source, destination, *args, **kwargs):
        nonlocal swapped
        if Path(source) == target and not swapped:
            swapped = True
            target.unlink()
            replacement.replace(target)
        return real_rename(source, destination, *args, **kwargs)

    monkeypatch.setattr(os, "rename", swap_before_rename)
    residue = pipeline_module._quarantine_delete_pipeline_file(
        target, None, None
    )
    assert swapped is True
    assert residue is not None
    assert not target.exists()
    assert (tmp_path / residue).read_bytes() == replacement_bytes


@pytest.mark.skipif(os.name != "nt", reason="Windows handle deletion regression")
def test_handle_delete_race_preserves_replacement_at_original_path(
    tmp_path: Path,
) -> None:
    target = tmp_path / "messages.json.partial"
    detached = tmp_path / "detached-original.partial"
    replacement = tmp_path / "external-replacement.bin"
    target.write_bytes(b"owned stale partial")
    replacement_bytes = b"replacement must remain"
    replacement.write_bytes(replacement_bytes)

    def swap_after_handle_validation() -> None:
        target.replace(detached)
        replacement.replace(target)

    residue = pipeline_module._delete_pipeline_file(
        target,
        race_hook=swap_after_handle_validation,
    )

    assert residue == target.name
    assert target.read_bytes() == replacement_bytes
    assert not detached.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows handle deletion regression")
def test_windows_handle_delete_avoids_path_unlink_and_chmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "messages.json.partial"
    target.write_bytes(b"owned stale partial")
    monkeypatch.setattr(
        Path,
        "unlink",
        lambda *_args, **_kwargs: pytest.fail("path unlink used on Windows"),
    )
    monkeypatch.setattr(
        os,
        "chmod",
        lambda *_args, **_kwargs: pytest.fail("path chmod used on Windows"),
    )

    assert pipeline_module._delete_pipeline_file(target) is None
    assert not target.exists()


def test_cleanup_attempts_every_resource_after_independent_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    temporary = tmp_path / ".normalized.sqlite3.synthetic.tmp"
    partials = (
        tmp_path / "messages.json.partial",
        tmp_path / "messages.csv.partial",
    )
    attempted: list[str] = []

    class BrokenConnection:
        in_transaction = True

        def execute(self, statement: str) -> None:
            attempted.append(statement)
            raise RuntimeError("rollback failed")

        def close(self) -> None:
            attempted.append("close")
            raise RuntimeError("close failed")

    class BrokenIterator:
        def close(self) -> None:
            attempted.append("iterator")
            raise RuntimeError("iterator failed")

    def remove_temporary(path: Path | None) -> tuple[str, ...]:
        attempted.append("temporary")
        raise RuntimeError("temporary failed")

    def remove_owned(paths: tuple[Path, ...]) -> tuple[str, ...]:
        attempted.append(paths[0].name)
        raise RuntimeError("partial failed")

    monkeypatch.setattr(pipeline, "_remove_temporary_index", remove_temporary)
    monkeypatch.setattr(pipeline, "_remove_owned", remove_owned)
    failures = pipeline._cleanup_failed_build(
        BrokenConnection(), temporary, partials, BrokenIterator()
    )
    assert attempted == [
        "ROLLBACK",
        "close",
        "iterator",
        "temporary",
        "messages.json.partial",
        "messages.csv.partial",
    ]
    assert failures == (
        "sqlite:rollback",
        "sqlite:close",
        "iterator:close",
        temporary.name,
        temporary.name + "-journal",
        "messages.json.partial",
        "messages.csv.partial",
    )


def test_cleanup_helpers_contain_unexpected_resource_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = prepared_pipeline(tmp_path)
    temporary = tmp_path / ".normalized.sqlite3.synthetic.tmp"
    partial = tmp_path / "messages.json.partial"

    monkeypatch.setattr(
        pipeline_module,
        "_delete_pipeline_file",
        lambda _path: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    assert pipeline._remove_temporary_index(temporary) == (
        temporary.name,
        temporary.name + "-journal",
    )
    assert pipeline._remove_owned((partial,)) == (partial.name,)

    monkeypatch.setattr(
        pipeline_module,
        "_owned_path",
        lambda *_args: (_ for _ in ()).throw(PermissionError("private")),
    )
    assert pipeline._remove_owned((partial,)) == (partial.name,)
