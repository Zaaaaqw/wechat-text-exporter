import hashlib
import sqlite3
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest

from fixture_factory import (
    FIXTURE_SECRET,
    authenticate_changed_ciphertext,
    corrupt_wal_page_hmac_with_valid_checksum,
    create_encrypted_fixture,
    create_encrypted_restart_wal_fixture,
    create_encrypted_wal_fixture,
)
from wtx.sqlcipher import (
    CipherParameters,
    DecodeError,
    Wechat411363Adapter,
    Wechat411156Adapter,
    decode_database,
    verify_first_page,
    _WAL_CHECKSUM_ORDERS,
    _wal_checksum,
)


def test_profile_is_immutable_and_exact() -> None:
    params = Wechat411363Adapter.parameters
    assert Wechat411363Adapter.version == "4.1.13.63"
    assert params == CipherParameters(
        page_size=4096,
        key_size=32,
        salt_size=16,
        iv_size=16,
        hmac_size=64,
        reserve_size=80,
        hmac_kdf_iterations=2,
        hmac_algorithm="sha512",
        plaintext_header_size=16,
        hmac_salt_mask=0x3A,
        page_number_byteorder="little",
    )
    with pytest.raises(Exception):
        params.page_size = 1  # type: ignore[misc]


def test_correct_key_verifies_and_decodes_multi_page_fixture(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    params = Wechat411363Adapter.parameters
    assert source.stat().st_size > params.page_size
    assert verify_first_page(source.read_bytes()[: params.page_size], keys[source.name], params)

    target = tmp_path / "decoded" / "messages.db"
    decode_database(source, target, keys[source.name], params, Event())

    assert target.read_bytes().startswith(b"SQLite format 3\x00")
    import sqlite3

    connection = sqlite3.connect("file:{}?mode=ro".format(target.as_posix()), uri=True)
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert connection.execute("SELECT display_name FROM contacts").fetchone() == (
            "艾丽丝",
        )
        assert connection.execute("SELECT COUNT(*) FROM messages").fetchone() == (2,)
    finally:
        connection.close()


def test_wrong_key_fails_verification_and_removes_failed_output(tmp_path: Path) -> None:
    source, _ = create_encrypted_fixture(tmp_path)
    wrong = bytes(reversed(FIXTURE_SECRET))
    assert not verify_first_page(
        source.read_bytes()[:4096], wrong, Wechat411363Adapter.parameters
    )
    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError, match="AUTHENTICATION_FAILED"):
        decode_database(
            source, target, wrong, Wechat411363Adapter.parameters, Event()
        )
    assert not target.exists()
    assert not target.with_name(target.name + ".decoding").exists()


@pytest.mark.parametrize("damage", ["truncated", "hmac"])
def test_truncated_or_corrupt_input_is_rejected(tmp_path: Path, damage: str) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    raw = bytearray(source.read_bytes())
    if damage == "truncated":
        raw = raw[:-1]
        expected = "TRUNCATED_PAGE"
    else:
        raw[4096 - 1] ^= 1
        expected = "AUTHENTICATION_FAILED"
    source.write_bytes(raw)
    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError, match=expected):
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )
    assert not target.exists()


def test_corrupt_later_page_is_authenticated_before_publication(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    raw = bytearray(source.read_bytes())
    raw[4096 + 100] ^= 1
    source.write_bytes(raw)
    target = tmp_path / "decoded.db"

    with pytest.raises(DecodeError, match="AUTHENTICATION_FAILED: page=2"):
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )

    assert not target.exists()


def test_cancellation_is_recoverable_and_leaves_no_output(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    cancel = Event()
    cancel.set()
    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            cancel,
        )
    assert caught.value.code == "CANCELLED"
    assert caught.value.recoverable
    assert not target.exists()


def test_cancellation_during_page_loop_removes_temporary_output(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)

    class CancelDuringSecondPage:
        calls = 0

        def is_set(self) -> bool:
            self.calls += 1
            return self.calls >= 3

    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            CancelDuringSecondPage(),  # type: ignore[arg-type]
        )
    assert caught.value.code == "CANCELLED"
    assert caught.value.recoverable
    assert not target.exists()
    assert not target.with_name(target.name + ".decoding").exists()


def test_integrity_failure_removes_output(tmp_path: Path, monkeypatch) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    import wtx.sqlcipher as module

    monkeypatch.setattr(module, "_integrity_ok", lambda _path, _cancel: False)
    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError, match="INTEGRITY_CHECK_FAILED"):
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )
    assert not target.exists()


def test_authenticated_but_invalid_sqlite_is_rejected(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    params = Wechat411363Adapter.parameters
    source.write_bytes(
        authenticate_changed_ciphertext(
            source.read_bytes(),
            keys[source.name],
            params,
            # First-page SQLite b-tree header after the encrypted file header.
            changed_offset=100,
        )
    )
    target = tmp_path / "decoded.db"

    with pytest.raises(DecodeError, match="INTEGRITY_CHECK_FAILED"):
        decode_database(source, target, keys[source.name], params, Event())

    assert not target.exists()


def test_target_must_stay_beneath_snapshot_working_directory(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot"
    source, keys = create_encrypted_fixture(snapshot)
    outside = tmp_path / "outside.db"
    with pytest.raises(DecodeError, match="INVALID_TARGET"):
        decode_database(
            source,
            outside,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )
    assert not outside.exists()


def test_decode_never_changes_snapshot_source(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    before = hashlib.sha256(source.read_bytes()).digest()

    decode_database(
        source,
        tmp_path / "decoded.db",
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    assert hashlib.sha256(source.read_bytes()).digest() == before


def test_secret_length_is_checked_without_echoing_secret(tmp_path: Path) -> None:
    source, _ = create_encrypted_fixture(tmp_path)
    secret = b"recognizable-invalid-secret"
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            tmp_path / "decoded.db",
            secret,
            Wechat411363Adapter.parameters,
            Event(),
        )
    assert caught.value.code == "INVALID_SECRET"
    assert secret.decode() not in str(caught.value)


def test_committed_wal_frames_are_merged_before_integrity_check(tmp_path: Path) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path)
    target = tmp_path / "decoded.db"

    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    connection = sqlite3.connect(target)
    try:
        assert connection.execute(
            "SELECT content FROM messages ORDER BY id"
        ).fetchall() == [("hello",), ("second page fixture",), ("wal-only",)]
    finally:
        connection.close()


@pytest.mark.parametrize(
    ("damage", "expected"),
    [
        ("truncated", "WAL_TRUNCATED"),
        ("magic", "WAL_HEADER_INVALID"),
        ("version", "WAL_UNSUPPORTED"),
        ("page_size", "WAL_PAGE_SIZE_MISMATCH"),
        ("header_checksum", "WAL_CHECKSUM_FAILED"),
        ("salt", "WAL_SALT_MISMATCH"),
        ("checksum", "WAL_CHECKSUM_FAILED"),
        ("page_hmac", "WAL_AUTHENTICATION_FAILED"),
    ],
)
def test_existing_invalid_wal_is_never_silently_ignored(
    tmp_path: Path, damage: str, expected: str
) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path)
    wal = source.with_name(source.name + "-wal")
    raw = bytearray(wal.read_bytes())
    if damage == "truncated":
        raw = raw[:-1]
    elif damage == "magic":
        raw[0] ^= 1
    elif damage == "version":
        raw[4:8] = (1).to_bytes(4, "big")
    elif damage == "page_size":
        raw[8:12] = (2048).to_bytes(4, "big")
    elif damage == "header_checksum":
        raw[24] ^= 1
    elif damage == "salt":
        raw[40] ^= 1
    elif damage == "checksum":
        raw[48] ^= 1
    elif damage == "page_hmac":
        raw = bytearray(
            corrupt_wal_page_hmac_with_valid_checksum(
                bytes(raw), Wechat411363Adapter.parameters
            )
        )
    wal.write_bytes(raw)
    target = tmp_path / "decoded.db"

    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )

    assert caught.value.code == expected
    assert not target.exists()


def test_explicit_main_database_only_decode_keeps_default_wal_strict(
    tmp_path: Path,
) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path)
    wal = source.with_name(source.name + "-wal")
    raw = bytearray(wal.read_bytes())
    raw[40] ^= 1
    wal.write_bytes(raw)
    target = tmp_path / "decoded.db"

    decode_database(
        source, target, keys[source.name], Wechat411363Adapter.parameters,
        Event(), merge_wal=False,
    )
    assert target.exists()
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source, tmp_path / "default.db", keys[source.name],
            Wechat411363Adapter.parameters, Event(),
        )
    assert caught.value.code == "WAL_SALT_MISMATCH"


def test_reset_wal_with_stale_preallocated_frames_uses_empty_valid_prefix(
    tmp_path: Path,
) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path)
    wal = source.with_name(source.name + "-wal")
    raw = bytearray(wal.read_bytes())
    raw[16] ^= 1  # New-generation header salt; frames are old generation.
    magic = struct.unpack(">I", raw[:4])[0]
    order = _WAL_CHECKSUM_ORDERS[magic]
    raw[24:32] = struct.pack(">II", *_wal_checksum(raw[:24], (0, 0), order))
    wal.write_bytes(raw)

    target = tmp_path / "decoded.db"
    decode_database(
        source, target, keys[source.name], Wechat411363Adapter.parameters, Event()
    )

    with sqlite3.connect(target) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_valid_uncommitted_wal_tail_is_ignored(tmp_path: Path) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path, uncommitted_tail=True)
    target = tmp_path / "decoded.db"

    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    connection = sqlite3.connect(target)
    try:
        contents = connection.execute(
            "SELECT content FROM messages ORDER BY id"
        ).fetchall()
    finally:
        connection.close()
    assert contents == [("hello",), ("second page fixture",), ("wal-only",)]


def test_restart_checkpoint_stale_physical_tail_is_ignored(tmp_path: Path) -> None:
    source, keys = create_encrypted_restart_wal_fixture(tmp_path)
    target = tmp_path / "decoded.db"

    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    connection = sqlite3.connect(target)
    try:
        contents = [
            row[0]
            for row in connection.execute(
                "SELECT content FROM messages ORDER BY id"
            ).fetchall()
        ]
    finally:
        connection.close()
    assert "before-restart-19" in contents
    assert contents[-1] == "restart-current"


def test_zero_byte_wal_is_an_empty_companion(tmp_path: Path) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    source.with_name(source.name + "-wal").write_bytes(b"")
    target = tmp_path / "decoded.db"

    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    assert target.read_bytes().startswith(b"SQLite format 3\x00")


@pytest.mark.parametrize("boundary", ["partial", "checksum"])
def test_outer_wal_damage_after_commit_ends_valid_prefix(
    tmp_path: Path, boundary: str
) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path, uncommitted_tail=True)
    wal = source.with_name(source.name + "-wal")
    raw = bytearray(wal.read_bytes())
    frame_size = 24 + Wechat411363Adapter.parameters.page_size
    if boundary == "partial":
        # Keep the first committed frame and replace the old tail with a fragment.
        raw = raw[: 32 + frame_size] + b"partial"
    else:
        # The second frame is outside the last valid commit prefix.
        raw[32 + frame_size + 16] ^= 1
    wal.write_bytes(raw)
    target = tmp_path / "decoded.db"

    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    connection = sqlite3.connect(target)
    try:
        contents = connection.execute(
            "SELECT content FROM messages ORDER BY id"
        ).fetchall()
    finally:
        connection.close()
    assert contents == [("hello",), ("second page fixture",), ("wal-only",)]


def test_inner_page_auth_failure_after_commit_remains_hard(tmp_path: Path) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path, uncommitted_tail=True)
    wal = source.with_name(source.name + "-wal")
    wal.write_bytes(
        corrupt_wal_page_hmac_with_valid_checksum(
            wal.read_bytes(), Wechat411363Adapter.parameters, frame_index=2
        )
    )
    target = tmp_path / "decoded.db"

    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )

    assert caught.value.code == "WAL_AUTHENTICATION_FAILED"
    assert not target.exists()


def test_cancellation_while_entering_wal_merge_cleans_owned_temp(
    tmp_path: Path, monkeypatch
) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path)
    cancel = Event()
    import wtx.sqlcipher as module

    original = module._page_authenticates
    main_pages = source.stat().st_size // Wechat411363Adapter.parameters.page_size
    calls = 0

    def stop_after_main(*args, **kwargs):
        nonlocal calls
        calls += 1
        result = original(*args, **kwargs)
        if calls == main_pages:
            cancel.set()
        return result

    monkeypatch.setattr(module, "_page_authenticates", stop_after_main)
    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            cancel,
        )
    assert caught.value.code == "CANCELLED"
    assert not target.exists()
    assert not tuple(tmp_path.glob("*.decoding"))


def test_concurrent_calls_use_distinct_owned_temporary_files(
    tmp_path: Path, monkeypatch
) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    import wtx.sqlcipher as module

    barrier = threading.Barrier(2)
    observed = []

    def concurrent_integrity(path, _cancel):
        observed.append(path)
        barrier.wait(timeout=5)
        return path.is_file()

    monkeypatch.setattr(module, "_integrity_ok", concurrent_integrity)
    target = tmp_path / "decoded.db"

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                decode_database,
                source,
                target,
                keys[source.name],
                Wechat411363Adapter.parameters,
                Event(),
            )
            for _ in range(2)
        ]
        for future in futures:
            future.result(timeout=10)

    assert len(set(observed)) == 2
    assert target.is_file()
    assert not tuple(tmp_path.glob("*.decoding"))


def test_failure_preserves_unowned_legacy_temp_file(tmp_path: Path) -> None:
    source, _ = create_encrypted_fixture(tmp_path)
    sentinel = tmp_path / "decoded.db.decoding"
    sentinel.write_bytes(b"not-created-by-this-call")

    with pytest.raises(DecodeError):
        decode_database(
            source,
            tmp_path / "decoded.db",
            bytes(reversed(FIXTURE_SECRET)),
            Wechat411363Adapter.parameters,
            Event(),
        )

    assert sentinel.read_bytes() == b"not-created-by-this-call"


def test_wal_and_main_snapshot_sources_remain_unchanged(tmp_path: Path) -> None:
    source, keys = create_encrypted_wal_fixture(tmp_path)
    wal = source.with_name(source.name + "-wal")
    hashes = {
        source: hashlib.sha256(source.read_bytes()).digest(),
        wal: hashlib.sha256(wal.read_bytes()).digest(),
    }

    decode_database(
        source,
        tmp_path / "decoded.db",
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    assert {
        path: hashlib.sha256(path.read_bytes()).digest() for path in hashes
    } == hashes


def test_trailing_preallocated_page_outside_declared_database_is_ignored(
    tmp_path: Path,
) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    source.write_bytes(
        source.read_bytes() + bytes(Wechat411363Adapter.parameters.page_size)
    )
    target = tmp_path / "decoded.db"

    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411363Adapter.parameters,
        Event(),
    )

    with sqlite3.connect(target) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert connection.execute("SELECT count(*) FROM messages").fetchone() == (2,)


def test_411156_accepts_nonfirst_stale_hmac_only_after_sqlite_integrity(
    tmp_path: Path,
) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    payload = bytearray(source.read_bytes())
    page_size = Wechat411156Adapter.parameters.page_size
    assert len(payload) >= page_size * 2
    payload[page_size * 2 - 1] ^= 0x01
    source.write_bytes(payload)

    with pytest.raises(DecodeError) as strict:
        decode_database(
            source,
            tmp_path / "strict.db",
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )
    assert strict.value.code == "AUTHENTICATION_FAILED"

    target = tmp_path / "decoded-411156.db"
    decode_database(
        source,
        target,
        keys[source.name],
        Wechat411156Adapter.parameters,
        Event(),
    )
    with sqlite3.connect(target) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_crypto_value_error_is_normalized_and_cleans_temp(
    tmp_path: Path, monkeypatch
) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    import wtx.sqlcipher as module

    monkeypatch.setattr(
        module.AES,
        "new",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("crypto detail")),
    )
    target = tmp_path / "decoded.db"
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )
    assert caught.value.code == "CRYPTO_FAILED"
    assert "crypto detail" not in str(caught.value)
    assert not target.exists()
    assert not tuple(tmp_path.glob(".*.decoding"))


@pytest.mark.parametrize(
    ("failing_name", "expected"),
    [("snapshot.db", "SOURCE_NOT_FOUND"), ("decoded.db", "INVALID_TARGET")],
)
def test_source_and_target_resolution_failures_are_classified_separately(
    tmp_path: Path, monkeypatch, failing_name: str, expected: str
) -> None:
    source, keys = create_encrypted_fixture(tmp_path)
    target = tmp_path / "decoded.db"
    original_resolve = Path.resolve

    def selective_failure(self, *args, **kwargs):
        if self.name == failing_name:
            raise OSError("path detail")
        return original_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", selective_failure)
    with pytest.raises(DecodeError) as caught:
        decode_database(
            source,
            target,
            keys[source.name],
            Wechat411363Adapter.parameters,
            Event(),
        )

    assert caught.value.code == expected
    assert "path detail" not in str(caught.value)
    assert not tuple(tmp_path.glob(".*.decoding"))


@pytest.mark.parametrize(
    "changes",
    [
        {"key_size": 15},
        {"iv_size": 8, "reserve_size": 72},
        {"plaintext_header_size": 8, "salt_size": 8},
        {"page_size": 4097},
    ],
)
def test_invalid_aes_and_page_geometry_is_rejected(changes) -> None:
    values = Wechat411363Adapter.parameters.__dict__.copy()
    values.update(changes)
    with pytest.raises(ValueError):
        CipherParameters(**values)
