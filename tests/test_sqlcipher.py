import hashlib
from pathlib import Path
from threading import Event

import pytest

from fixture_factory import (
    FIXTURE_SECRET,
    authenticate_changed_ciphertext,
    create_encrypted_fixture,
)
from wtx.sqlcipher import (
    CipherParameters,
    DecodeError,
    Wechat411363Adapter,
    decode_database,
    verify_first_page,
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
