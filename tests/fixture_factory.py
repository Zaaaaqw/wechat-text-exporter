"""Synthetic SQLite/SQLCipher-compatible fixtures for decoder tests only."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import struct
from pathlib import Path
from typing import Dict, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2

from wtx.sqlcipher import CipherParameters, Wechat411363Adapter


SQLITE_HEADER = b"SQLite format 3\x00"
FIXTURE_SECRET = bytes(range(32))


def create_encrypted_fixture(root: Path) -> Tuple[Path, Dict[str, bytes]]:
    """Create a deterministic-key encrypted database containing known text rows."""

    root.mkdir(parents=True, exist_ok=True)
    plain = root / "plain.db"
    encrypted = root / "snapshot.db"
    connection = sqlite3.connect(plain)
    try:
        connection.execute("PRAGMA page_size=4096")
        connection.execute("VACUUM")
        connection.execute(
            "CREATE TABLE contacts (username TEXT PRIMARY KEY, display_name TEXT)"
        )
        connection.execute(
            "CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, "
            "created_at INTEGER, content TEXT)"
        )
        connection.execute("INSERT INTO contacts VALUES ('alice', '艾丽丝')")
        connection.executemany(
            "INSERT INTO messages(sender, created_at, content) VALUES (?, ?, ?)",
            [
                ("alice", 1_700_000_000, "hello"),
                ("alice", 1_700_000_001, "second page fixture"),
            ],
        )
        connection.commit()
    finally:
        connection.close()

    _add_reserved_bytes(plain, Wechat411363Adapter.parameters.reserve_size)
    encrypted.write_bytes(
        encrypt_database_bytes(
            plain.read_bytes(), FIXTURE_SECRET, Wechat411363Adapter.parameters
        )
    )
    plain.unlink()
    return encrypted, {encrypted.name: FIXTURE_SECRET}


def create_encrypted_wal_fixture(
    root: Path, *, uncommitted_tail: bool = False
) -> Tuple[Path, Dict[str, bytes]]:
    """Create a main snapshot plus a committed row that exists only in its WAL."""

    root.mkdir(parents=True, exist_ok=True)
    source = root / "snapshot.db"
    _create_plain_database(source)
    _add_reserved_bytes(source, Wechat411363Adapter.parameters.reserve_size)
    connection = sqlite3.connect(source)
    try:
        assert connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        connection.execute("PRAGMA wal_autocheckpoint=0")
        connection.execute(
            "INSERT INTO messages(sender, created_at, content) VALUES (?, ?, ?)",
            ("alice", 1_700_000_002, "wal-only"),
        )
        connection.commit()
        if uncommitted_tail:
            connection.execute(
                "INSERT INTO messages(sender, created_at, content) VALUES (?, ?, ?)",
                ("alice", 1_700_000_003, "uncommitted-tail"),
            )
            connection.commit()
        main_plain = source.read_bytes()
        wal_plain = source.with_name(source.name + "-wal").read_bytes()
    finally:
        connection.close()
    params = Wechat411363Adapter.parameters
    salt = bytes(range(16, 16 + params.salt_size))
    source.write_bytes(encrypt_database_bytes(main_plain, FIXTURE_SECRET, params, salt=salt))
    source.with_name(source.name + "-wal").write_bytes(
        _encrypt_wal_bytes(
            wal_plain,
            FIXTURE_SECRET,
            params,
            salt,
            clear_last_commit=uncommitted_tail,
        )
    )
    return source, {source.name: FIXTURE_SECRET}


def create_encrypted_restart_wal_fixture(
    root: Path,
) -> Tuple[Path, Dict[str, bytes]]:
    """Use SQLite RESTART to leave stale physical frames after a valid prefix."""

    root.mkdir(parents=True, exist_ok=True)
    source = root / "snapshot.db"
    _create_plain_database(source)
    _add_reserved_bytes(source, Wechat411363Adapter.parameters.reserve_size)
    connection = sqlite3.connect(source)
    try:
        assert connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        connection.execute("PRAGMA wal_autocheckpoint=0")
        for index in range(20):
            connection.execute(
                "INSERT INTO messages(sender, created_at, content) VALUES (?, ?, ?)",
                ("alice", 1_700_001_000 + index, "before-restart-{}".format(index)),
            )
            connection.commit()
        wal_path = source.with_name(source.name + "-wal")
        old_size = wal_path.stat().st_size
        checkpoint = connection.execute("PRAGMA wal_checkpoint(RESTART)").fetchone()
        assert checkpoint is not None and checkpoint[0] == 0
        connection.execute(
            "INSERT INTO messages(sender, created_at, content) VALUES (?, ?, ?)",
            ("alice", 1_700_002_000, "restart-current"),
        )
        connection.commit()
        assert wal_path.stat().st_size == old_size
        assert connection.execute(
            "SELECT content FROM messages ORDER BY id DESC LIMIT 1"
        ).fetchone() == ("restart-current",)
        main_plain = source.read_bytes()
        wal_plain = wal_path.read_bytes()
    finally:
        connection.close()
    params = Wechat411363Adapter.parameters
    salt = bytes(range(16, 16 + params.salt_size))
    source.write_bytes(encrypt_database_bytes(main_plain, FIXTURE_SECRET, params, salt=salt))
    source.with_name(source.name + "-wal").write_bytes(
        _encrypt_wal_bytes(wal_plain, FIXTURE_SECRET, params, salt)
    )
    return source, {source.name: FIXTURE_SECRET}


def encrypt_database_bytes(
    plaintext: bytes,
    secret: bytes,
    params: CipherParameters,
    *,
    salt: Optional[bytes] = None,
) -> bytes:
    """Transform valid reserved-byte SQLite pages using the production profile."""

    assert plaintext.startswith(SQLITE_HEADER)
    assert len(plaintext) % params.page_size == 0
    salt = salt or bytes(range(16, 16 + params.salt_size))
    hmac_key = PBKDF2(
        secret,
        bytes(value ^ params.hmac_salt_mask for value in salt),
        dkLen=params.key_size,
        count=params.hmac_kdf_iterations,
        hmac_hash_module=SHA512,
    )
    output = bytearray()
    for page_index in range(len(plaintext) // params.page_size):
        page_number = page_index + 1
        page = plaintext[
            page_index * params.page_size : (page_index + 1) * params.page_size
        ]
        offset = params.plaintext_header_size if page_number == 1 else 0
        data_end = params.page_size - params.reserve_size
        iv = hashlib.sha256(b"fixture-iv" + page_number.to_bytes(4, "big")).digest()[
            : params.iv_size
        ]
        ciphertext = AES.new(secret, AES.MODE_CBC, iv).encrypt(page[offset:data_end])
        digest = hmac.new(
            hmac_key,
            ciphertext + iv + page_number.to_bytes(4, params.page_number_byteorder),
            params.hmac_algorithm,
        ).digest()
        encoded = bytearray(params.page_size)
        if page_number == 1:
            encoded[: params.salt_size] = salt
        encoded[offset:data_end] = ciphertext
        encoded[data_end : data_end + params.iv_size] = iv
        encoded[
            data_end + params.iv_size : data_end + params.iv_size + params.hmac_size
        ] = digest
        output.extend(encoded)
    return bytes(output)


def _encrypt_wal_bytes(
    plaintext: bytes,
    secret: bytes,
    params: CipherParameters,
    salt: bytes,
    *,
    clear_last_commit: bool = False,
) -> bytes:
    output = bytearray(plaintext[:32])
    magic, _version, page_size = struct.unpack(">III", plaintext[:12])
    checksum_order = "little" if magic == 0x377F0682 else "big"
    assert page_size == params.page_size
    checksum = _wal_checksum(output[:24], (0, 0), checksum_order)
    assert checksum == struct.unpack(">II", output[24:32])
    position = 32
    frame_index = 0
    frame_count = (len(plaintext) - 32) // (24 + params.page_size)
    while position < len(plaintext):
        frame_index += 1
        frame_header = bytearray(plaintext[position : position + 24])
        if clear_last_commit and frame_index == frame_count:
            frame_header[4:8] = bytes(4)
        page_number = int.from_bytes(frame_header[:4], "big")
        page = plaintext[position + 24 : position + 24 + params.page_size]
        encrypted_page = _encrypt_page(
            page, page_number, secret, params, salt, iv_counter=10_000 + frame_index
        )
        checksum = _wal_checksum(
            bytes(frame_header[:8]) + encrypted_page, checksum, checksum_order
        )
        frame_header[16:24] = struct.pack(">II", *checksum)
        output.extend(frame_header)
        output.extend(encrypted_page)
        position += 24 + params.page_size
    return bytes(output)


def corrupt_wal_page_hmac_with_valid_checksum(
    encrypted: bytes, params: CipherParameters, *, frame_index: int = 1
) -> bytes:
    """Change one page HMAC while retaining valid outer WAL checksums."""

    output = bytearray(encrypted)
    frame_size = 24 + params.page_size
    output[32 + (frame_index - 1) * frame_size + 24 + params.page_size - 1] ^= 1
    magic = int.from_bytes(output[:4], "big")
    byteorder = "little" if magic == 0x377F0682 else "big"
    checksum = _wal_checksum(output[:24], (0, 0), byteorder)
    position = 32
    while position < len(output):
        frame_header = output[position : position + 24]
        page = output[position + 24 : position + 24 + params.page_size]
        checksum = _wal_checksum(bytes(frame_header[:8]) + bytes(page), checksum, byteorder)
        output[position + 16 : position + 24] = struct.pack(">II", *checksum)
        position += frame_size
    return bytes(output)


def _encrypt_page(
    page: bytes,
    page_number: int,
    secret: bytes,
    params: CipherParameters,
    salt: bytes,
    *,
    iv_counter: int,
) -> bytes:
    hmac_key = PBKDF2(
        secret,
        bytes(value ^ params.hmac_salt_mask for value in salt),
        dkLen=params.key_size,
        count=params.hmac_kdf_iterations,
        hmac_hash_module=SHA512,
    )
    offset = params.plaintext_header_size if page_number == 1 else 0
    data_end = params.page_size - params.reserve_size
    iv = hashlib.sha256(b"fixture-iv" + iv_counter.to_bytes(8, "big")).digest()[
        : params.iv_size
    ]
    ciphertext = AES.new(secret, AES.MODE_CBC, iv).encrypt(page[offset:data_end])
    digest = hmac.new(
        hmac_key,
        ciphertext + iv + page_number.to_bytes(4, params.page_number_byteorder),
        params.hmac_algorithm,
    ).digest()
    encoded = bytearray(params.page_size)
    if page_number == 1:
        encoded[: params.salt_size] = salt
    encoded[offset:data_end] = ciphertext
    encoded[data_end : data_end + params.iv_size] = iv
    encoded[data_end + params.iv_size :] = digest
    return bytes(encoded)


def _wal_checksum(
    data: bytes, initial: Tuple[int, int], byteorder: str
) -> Tuple[int, int]:
    assert len(data) % 8 == 0
    first, second = initial
    for offset in range(0, len(data), 8):
        word1 = int.from_bytes(data[offset : offset + 4], byteorder)
        word2 = int.from_bytes(data[offset + 4 : offset + 8], byteorder)
        first = (first + word1 + second) & 0xFFFFFFFF
        second = (second + word2 + first) & 0xFFFFFFFF
    return first, second


def _create_plain_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA page_size=4096")
        connection.execute("VACUUM")
        connection.execute(
            "CREATE TABLE contacts (username TEXT PRIMARY KEY, display_name TEXT)"
        )
        connection.execute(
            "CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, "
            "created_at INTEGER, content TEXT)"
        )
        connection.execute("INSERT INTO contacts VALUES ('alice', '艾丽丝')")
        connection.executemany(
            "INSERT INTO messages(sender, created_at, content) VALUES (?, ?, ?)",
            [
                ("alice", 1_700_000_000, "hello"),
                ("alice", 1_700_000_001, "second page fixture"),
            ],
        )
        connection.commit()
    finally:
        connection.close()


def authenticate_changed_ciphertext(
    encrypted: bytes,
    secret: bytes,
    params: CipherParameters,
    *,
    changed_offset: int,
) -> bytes:
    """Damage ciphertext but refresh its HMAC to exercise SQLite validation."""

    output = bytearray(encrypted)
    output[changed_offset] ^= 1
    page_number = changed_offset // params.page_size + 1
    page_start = (page_number - 1) * params.page_size
    page = output[page_start : page_start + params.page_size]
    offset = params.plaintext_header_size if page_number == 1 else 0
    data_end = params.page_size - params.reserve_size
    iv_end = data_end + params.iv_size
    salt = output[: params.salt_size]
    hmac_key = PBKDF2(
        secret,
        bytes(value ^ params.hmac_salt_mask for value in salt),
        dkLen=params.key_size,
        count=params.hmac_kdf_iterations,
        hmac_hash_module=SHA512,
    )
    page[iv_end:] = hmac.new(
        hmac_key,
        bytes(page[offset:data_end])
        + bytes(page[data_end:iv_end])
        + page_number.to_bytes(4, params.page_number_byteorder),
        params.hmac_algorithm,
    ).digest()
    output[page_start : page_start + params.page_size] = page
    return bytes(output)


def _add_reserved_bytes(path: Path, reserve_size: int) -> None:
    """Create a valid SQLite fixture whose pages reserve the requested trailer."""

    raw = bytearray(path.read_bytes())
    page_size = int.from_bytes(raw[16:18], "big")
    for page_index in range(len(raw) // page_size):
        start = page_index * page_size
        page = bytearray(raw[start : start + page_size])
        header = 100 if page_index == 0 else 0
        page_type = page[header]
        if page_type not in (2, 5, 10, 13):
            raise AssertionError("fixture contains an unsupported SQLite page")
        header_size = 12 if page_type in (2, 5) else 8
        count = int.from_bytes(page[header + 3 : header + 5], "big")
        content_start = int.from_bytes(page[header + 5 : header + 7], "big")
        if content_start < reserve_size:
            raise AssertionError("fixture page is too full for reserved bytes")
        page[content_start - reserve_size : page_size - reserve_size] = page[
            content_start:page_size
        ]
        page[page_size - reserve_size :] = bytes(reserve_size)
        page[header + 5 : header + 7] = (content_start - reserve_size).to_bytes(
            2, "big"
        )
        for cell_index in range(count):
            pointer = header + header_size + cell_index * 2
            value = int.from_bytes(page[pointer : pointer + 2], "big")
            page[pointer : pointer + 2] = (value - reserve_size).to_bytes(2, "big")
        raw[start : start + page_size] = page
    raw[20] = reserve_size
    path.write_bytes(raw)
    # VACUUM asks SQLite itself to compact the converted pages and makes the
    # synthetic file suitable for a meaningful integrity_check.
    connection = sqlite3.connect(path)
    try:
        connection.execute("VACUUM")
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        connection.close()
