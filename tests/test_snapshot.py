import hashlib
import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from threading import Event

import pytest
import wtx.snapshot as snapshot_module

from wtx.discovery import DiscoveryResult
from wtx.snapshot import (
    INCOMPLETE_NAME,
    MANIFEST_NAME,
    MIB,
    SnapshotError,
    SnapshotResult,
    SnapshotService,
)


def _discovery(db_storage: Path) -> DiscoveryResult:
    return DiscoveryResult(
        executable=Path("Weixin.exe"),
        version="4.1.13.63",
        pid=41363,
        account_id="wxid_fixture",
        account_root=db_storage.parent,
        db_storage=db_storage,
    )


def _database_tree(root: Path) -> dict:
    message = root / "message"
    contact = root / "contact"
    message.mkdir(parents=True)
    contact.mkdir(parents=True)
    payloads = {
        message / "message_0.db": b"message database",
        message / "message_0.db-wal": b"wal",
        message / "message_0.db-shm": b"shm",
        contact / "contact.db": b"contact database",
    }
    for path, payload in payloads.items():
        path.write_bytes(payload)
    (root / "ignored.db-wal").write_bytes(b"orphan")
    (root / "notes.txt").write_text("ignored", encoding="utf-8")
    return payloads


def _service(*, process_names=(), free=10**12) -> SnapshotService:
    return SnapshotService(
        process_names=lambda: process_names,
        disk_usage=lambda _path: (free * 2, free, free),
    )


def test_enumerates_databases_and_only_their_wal_shm_companions(tmp_path):
    source = tmp_path / "db_storage"
    payloads = _database_tree(source)

    files = SnapshotService.enumerate_files(source)

    assert files == tuple(sorted(payloads, key=lambda item: item.as_posix()))


def test_required_space_is_data_plus_ten_percent_rounded_up_plus_64_mib(tmp_path):
    source = tmp_path / "db_storage"
    payloads = _database_tree(source)
    total = sum(len(payload) for payload in payloads.values())

    assert _service().estimate_required_bytes(source) == total + (total + 9) // 10 + 64 * MIB


@pytest.mark.parametrize("running", ["Weixin.exe", "WECHAT.EXE"])
def test_refuses_before_creating_destination_while_wechat_is_alive(tmp_path, running):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"

    with pytest.raises(SnapshotError) as raised:
        _service(process_names=("unrelated.exe", running)).create(
            _discovery(source), destination, Event()
        )

    assert raised.value.code == "WECHAT_RUNNING"
    assert not destination.exists()


def test_public_process_gate_matches_snapshot_names():
    assert _service(process_names=("unrelated.exe",)).wechat_running() is False
    assert _service(process_names=("Weixin.exe",)).wechat_running() is True
    assert _service(process_names=("WeChat.exe",)).wechat_running() is True


def test_live_stable_snapshot_allows_running_process_and_verifies_files(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"

    result = _service(process_names=("Weixin.exe",)).create(
        _discovery(source),
        destination,
        Event(),
        allow_wechat_running=True,
    )

    assert SnapshotService.verify_snapshot_files(result) is True
    first = result.files[0]
    first.write_bytes(first.read_bytes() + b"changed")
    assert SnapshotService.verify_snapshot_files(result) is False


def test_insufficient_space_fails_before_producing_an_incomplete_snapshot(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"

    with pytest.raises(SnapshotError) as raised:
        _service(free=1).create(_discovery(source), destination, Event())

    assert raised.value.code == "INSUFFICIENT_SPACE"
    assert raised.value.available_bytes == 1
    assert raised.value.required_bytes > 1
    assert not destination.exists()


def test_success_hashes_source_and_copy_and_atomically_completes(tmp_path):
    source = tmp_path / "db_storage"
    payloads = _database_tree(source)
    destination = tmp_path / "snapshot"

    result = _service().create(_discovery(source), destination, Event())

    expected_keys = sorted(path.relative_to(source).as_posix() for path in payloads)
    assert tuple(result.source_hashes) == tuple(expected_keys)
    assert tuple(path.relative_to(destination).as_posix() for path in result.files) == tuple(
        expected_keys
    )
    for relative, digest in result.source_hashes.items():
        assert digest == hashlib.sha256((source / relative).read_bytes()).hexdigest()
        assert digest == hashlib.sha256((destination / relative).read_bytes()).hexdigest()
    manifest = json.loads((destination / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["state"] == "complete"
    assert not (destination / INCOMPLETE_NAME).exists()
    with pytest.raises(FrozenInstanceError):
        result.root = source
    with pytest.raises(TypeError):
        result.source_hashes["new.db"] = "digest"


def test_complete_manifest_is_the_last_atomic_replace_and_sources_are_rb_only(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    source_modes = []
    replacements = []
    original_open = Path.open
    original_replace = snapshot_module.os.replace

    def recording_open(path, mode="r", *args, **kwargs):
        if path == source or source in path.parents:
            source_modes.append(mode)
        return original_open(path, mode, *args, **kwargs)

    def recording_replace(old, new):
        replacements.append((Path(old), Path(new)))
        return original_replace(old, new)

    monkeypatch.setattr(Path, "open", recording_open)
    monkeypatch.setattr(snapshot_module.os, "replace", recording_replace)

    _service().create(_discovery(source), destination, Event())

    assert source_modes and set(source_modes) == {"rb"}
    assert replacements[-1] == (
        destination / INCOMPLETE_NAME,
        destination / MANIFEST_NAME,
    )


def test_copy_failure_leaves_incomplete_marker_and_no_complete_manifest(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    original = SnapshotService._copy_and_hash

    def fail_on_second(self, source_path, target_path, cancel):
        if source_path.name == "message_0.db-shm":
            raise OSError("fixture copy failure")
        return original(self, source_path, target_path, cancel)

    monkeypatch.setattr(SnapshotService, "_copy_and_hash", fail_on_second)

    with pytest.raises(OSError, match="fixture copy failure"):
        _service().create(_discovery(source), destination, Event())

    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_existing_valid_snapshot_is_reused_without_disk_or_copy_queries(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    first = _service().create(_discovery(source), destination, Event())
    manifest_mtime = (destination / MANIFEST_NAME).stat().st_mtime_ns

    second = SnapshotService(
        process_names=lambda: (),
        disk_usage=lambda _path: (_ for _ in ()).throw(
            AssertionError("disk query should be skipped")
        ),
    ).create(_discovery(source), destination, Event())

    assert second == first
    assert (destination / MANIFEST_NAME).stat().st_mtime_ns == manifest_mtime


def test_valid_snapshot_is_reused_after_weixin_restarts_without_copying(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    first = _service().create(_discovery(source), destination, Event())

    def unexpected_copy(*_args, **_kwargs):
        raise AssertionError("valid snapshot must not be copied again")

    monkeypatch.setattr(SnapshotService, "_copy_and_hash", unexpected_copy)
    service = SnapshotService(
        process_names=lambda: ("Weixin.exe",),
        disk_usage=lambda _path: (_ for _ in ()).throw(
            AssertionError("valid snapshot must not need a disk query")
        ),
    )

    second = service.create(_discovery(source), destination, Event())

    assert second == first
    assert not (destination / INCOMPLETE_NAME).exists()


def test_changed_source_file_set_invalidates_existing_snapshot(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    first = _service().create(_discovery(source), destination, Event())
    (source / "contact" / "added.db").write_bytes(b"added")

    second = _service().create(_discovery(source), destination, Event())

    assert "contact/added.db" not in first.source_hashes
    assert "contact/added.db" in second.source_hashes


def test_invalid_existing_snapshot_is_recreated(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    _service().create(_discovery(source), destination, Event())
    copied = destination / "contact" / "contact.db"
    copied.write_bytes(b"corrupt")

    result = _service().create(_discovery(source), destination, Event())

    assert copied.read_bytes() == (source / "contact" / "contact.db").read_bytes()
    assert result.source_hashes["contact/contact.db"] == hashlib.sha256(
        copied.read_bytes()
    ).hexdigest()


class _CancelDuringCopy:
    def __init__(self):
        self.calls = 0

    def is_set(self):
        self.calls += 1
        return self.calls >= 5


def test_cancellation_during_copy_leaves_incomplete_marker(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"

    with pytest.raises(SnapshotError) as raised:
        _service().create(_discovery(source), destination, _CancelDuringCopy())

    assert raised.value.code == "CANCELLED"
    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_process_starting_during_copy_prevents_complete_transition(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    observations = iter(((), ("WeChat.exe",)))
    service = SnapshotService(
        process_names=lambda: next(observations),
        disk_usage=lambda _path: (10**12, 10**12, 10**12),
    )

    with pytest.raises(SnapshotError) as raised:
        service.create(_discovery(source), destination, Event())

    assert raised.value.code == "WECHAT_RUNNING"
    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_first_source_mutated_after_second_copy_never_publishes_complete(tmp_path, monkeypatch):
    source = tmp_path / "db_storage"
    source.mkdir()
    first = source / "a.db"
    second = source / "b.db"
    first.write_bytes(b"first version")
    second.write_bytes(b"second database")
    destination = tmp_path / "snapshot"
    original = SnapshotService._copy_and_hash

    def mutate_first_after_second(self, source_path, target_path, cancel):
        digest = original(self, source_path, target_path, cancel)
        if source_path == second:
            first.write_bytes(b"changed after its copy")
        return digest

    monkeypatch.setattr(
        SnapshotService, "_copy_and_hash", mutate_first_after_second
    )

    with pytest.raises(SnapshotError) as raised:
        _service().create(_discovery(source), destination, Event())

    assert raised.value.code == "SOURCE_CHANGED"
    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_first_source_mutated_while_second_final_hash_never_completes(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    source.mkdir()
    first = source / "a.db"
    second = source / "b.db"
    first.write_bytes(b"first database")
    second.write_bytes(b"second database")
    destination = tmp_path / "snapshot"
    original = snapshot_module._sha256_file
    calls = 0

    def mutate_first_during_second_final_hash(path, event=None):
        nonlocal calls
        calls += 1
        if calls == 6 and path == second:
            first.write_bytes(b"changed during final pass")
        return original(path, event)

    monkeypatch.setattr(
        snapshot_module, "_sha256_file", mutate_first_during_second_final_hash
    )

    with pytest.raises(SnapshotError) as raised:
        _service().create(_discovery(source), destination, Event())

    assert raised.value.code == "SOURCE_CHANGED"
    assert calls == 6
    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_final_source_identity_failure_is_typed_and_keeps_incomplete(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    source.mkdir()
    database = source / "a.db"
    database.write_bytes(b"database")
    destination = tmp_path / "snapshot"
    original = Path.resolve

    def fail_database_identity(path, *args, **kwargs):
        if path == database:
            raise OSError("fixture identity failure")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_database_identity)

    with pytest.raises(SnapshotError) as raised:
        _service().create(_discovery(source), destination, Event())

    assert raised.value.code == "SOURCE_CHANGED"
    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_cancellation_during_final_source_rehash_keeps_snapshot_incomplete(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    source.mkdir()
    (source / "a.db").write_bytes(b"first database")
    (source / "b.db").write_bytes(b"second database")
    destination = tmp_path / "snapshot"
    cancel = Event()
    calls = 0
    original = snapshot_module._sha256_file

    def cancel_after_first_final_hash(path, event=None):
        nonlocal calls
        result = original(path, event)
        calls += 1
        if calls == 5:
            cancel.set()
        return result

    monkeypatch.setattr(snapshot_module, "_sha256_file", cancel_after_first_final_hash)

    with pytest.raises(SnapshotError) as raised:
        _service().create(_discovery(source), destination, cancel)

    assert raised.value.code == "CANCELLED"
    assert calls == 5
    assert (destination / INCOMPLETE_NAME).is_file()
    assert not (destination / MANIFEST_NAME).exists()


def test_pre_cancelled_request_does_not_create_destination(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    destination = tmp_path / "snapshot"
    cancel = Event()
    cancel.set()

    with pytest.raises(SnapshotError) as raised:
        _service().create(_discovery(source), destination, cancel)

    assert raised.value.code == "CANCELLED"
    assert not destination.exists()


def test_verify_source_unchanged_detects_changes_and_new_database_files(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    result = _service().create(_discovery(source), tmp_path / "snapshot", Event())

    assert SnapshotService.verify_source_unchanged(result, source)
    (source / "contact" / "contact.db").write_bytes(b"changed")
    assert not SnapshotService.verify_source_unchanged(result, source)

    (source / "contact" / "contact.db").write_bytes(b"contact database")
    (source / "message" / "new.db").write_bytes(b"new")
    assert not SnapshotService.verify_source_unchanged(result, source)


def test_verify_source_unchanged_detects_removed_file_and_bad_expected_hash(tmp_path):
    source = tmp_path / "db_storage"
    _database_tree(source)
    result = _service().create(_discovery(source), tmp_path / "snapshot", Event())
    hashes = dict(result.source_hashes)
    hashes["contact/contact.db"] = "0" * 64

    assert not SnapshotService.verify_source_unchanged(
        SnapshotResult(result.root, result.files, hashes), source
    )
    (source / "contact" / "contact.db").unlink()
    assert not SnapshotService.verify_source_unchanged(result, source)


def test_verify_source_unchanged_rejects_cross_file_mutation_during_last_hash(
    tmp_path, monkeypatch
):
    source = tmp_path / "db_storage"
    source.mkdir()
    first = source / "a.db"
    second = source / "b.db"
    first.write_bytes(b"first database")
    second.write_bytes(b"second database")
    result = _service().create(_discovery(source), tmp_path / "snapshot", Event())
    original = snapshot_module._sha256_file
    hashed = []

    def mutate_first_when_hashing_second(path, event=None):
        hashed.append(path)
        if path == second:
            first.write_bytes(b"changed during later hash")
        return original(path, event)

    monkeypatch.setattr(snapshot_module, "_sha256_file", mutate_first_when_hashing_second)

    assert not SnapshotService.verify_source_unchanged(result, source)
    assert hashed == [first, second]


def test_tasklist_timeout_has_stable_process_diagnostic(monkeypatch) -> None:
    import os
    import subprocess
    import pytest
    import wtx.snapshot as snapshot

    if os.name != "nt":
        pytest.skip("Windows tasklist probe")
    seen = {}

    def timeout_probe(*args, **kwargs):
        seen.update(kwargs)
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(snapshot.subprocess, "run", timeout_probe)
    with pytest.raises(snapshot.SnapshotError) as raised:
        snapshot._default_process_names()
    assert raised.value.code == "PROCESS_CHECK_FAILED"
    assert seen["timeout"] <= 5


def test_tasklist_denial_falls_back_to_toolhelp(monkeypatch) -> None:
    import os
    import subprocess

    if os.name != "nt":
        pytest.skip("Windows process enumeration")

    monkeypatch.setattr(
        snapshot_module.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 1, "", "denied"),
    )
    monkeypatch.setattr(
        snapshot_module, "_toolhelp_process_names", lambda: ("Weixin.exe",)
    )
    assert snapshot_module._default_process_names() == ("Weixin.exe",)
