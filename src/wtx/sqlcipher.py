"""Verify and decode authenticated database pages from a snapshot."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from Crypto.Cipher import AES


SQLITE_HEADER = b"SQLite format 3\x00"


@dataclass(frozen=True)
class CipherParameters:
    page_size: int
    key_size: int
    salt_size: int
    iv_size: int
    hmac_size: int
    reserve_size: int
    hmac_kdf_iterations: int
    hmac_algorithm: str
    plaintext_header_size: int
    hmac_salt_mask: int
    page_number_byteorder: str

    def __post_init__(self) -> None:
        positive = (
            self.page_size,
            self.key_size,
            self.salt_size,
            self.iv_size,
            self.hmac_size,
            self.reserve_size,
            self.hmac_kdf_iterations,
            self.plaintext_header_size,
        )
        if any(value <= 0 for value in positive):
            raise ValueError("cipher parameters must be positive")
        if self.reserve_size != self.iv_size + self.hmac_size:
            raise ValueError("reserve size must contain exactly IV and HMAC")
        if self.plaintext_header_size != self.salt_size:
            raise ValueError("salt must replace the plaintext header")
        if self.page_size <= self.reserve_size + self.plaintext_header_size:
            raise ValueError("page contains no encrypted payload")
        if self.hmac_salt_mask not in range(256):
            raise ValueError("HMAC salt mask must be one byte")
        if self.page_number_byteorder not in ("little", "big"):
            raise ValueError("unsupported page number byte order")
        try:
            digest_size = hashlib.new(self.hmac_algorithm).digest_size
        except (TypeError, ValueError) as error:
            raise ValueError("unsupported HMAC algorithm") from error
        if digest_size != self.hmac_size:
            raise ValueError("HMAC size does not match its algorithm")
        if (self.page_size - self.reserve_size) % AES.block_size:
            raise ValueError("encrypted page payload must be block aligned")


class Wechat411363Adapter:
    version = "4.1.13.63"
    parameters = CipherParameters(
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


class DecodeError(RuntimeError):
    """Stable, secret-free classification of a decode failure."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        self.recoverable = code == "CANCELLED"
        super().__init__(code if not detail else "{}: {}".format(code, detail))


def verify_first_page(
    page: bytes, secret: bytes, params: CipherParameters
) -> bool:
    """Authenticate a first encrypted page without exposing decoded content."""

    try:
        if len(secret) != params.key_size or len(page) != params.page_size:
            return False
        salt = page[: params.salt_size]
        hmac_key = _derive_hmac_key(secret, salt, params)
        try:
            return _page_authenticates(page, 1, hmac_key, params)
        finally:
            _zero(hmac_key)
    except (TypeError, ValueError):
        return False


def decode_database(
    source: Path,
    target: Path,
    secret: bytes,
    params: CipherParameters,
    cancel: Event,
) -> None:
    """Decode one authenticated snapshot database and validate the SQLite copy."""

    if len(secret) != params.key_size:
        raise DecodeError("INVALID_SECRET")
    source_path, target_path = _validated_paths(Path(source), Path(target))
    temporary = target_path.with_name(target_path.name + ".decoding")
    _remove(temporary)
    _check_cancel(cancel)
    try:
        file_size = source_path.stat().st_size
        if file_size == 0 or file_size % params.page_size:
            raise DecodeError("TRUNCATED_PAGE")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with source_path.open("rb") as input_stream:
            first_page = input_stream.read(params.page_size)
            salt = first_page[: params.salt_size]
            hmac_key = _derive_hmac_key(secret, salt, params)
            try:
                with temporary.open("xb") as output_stream:
                    page_number = 1
                    page = first_page
                    while page:
                        _check_cancel(cancel)
                        if len(page) != params.page_size:
                            raise DecodeError("TRUNCATED_PAGE")
                        if not _page_authenticates(
                            page, page_number, hmac_key, params
                        ):
                            raise DecodeError(
                                "AUTHENTICATION_FAILED", "page={}".format(page_number)
                            )
                        output_stream.write(
                            _decrypt_page(page, page_number, secret, params)
                        )
                        page_number += 1
                        page = input_stream.read(params.page_size)
                    output_stream.flush()
                    os.fsync(output_stream.fileno())
            finally:
                _zero(hmac_key)
        _check_cancel(cancel)
        if not _integrity_ok(temporary, cancel):
            raise DecodeError("INTEGRITY_CHECK_FAILED")
        _check_cancel(cancel)
        os.replace(str(temporary), str(target_path))
    except DecodeError:
        _remove(temporary)
        raise
    except (OSError, sqlite3.Error) as error:
        _remove(temporary)
        raise DecodeError("DECODE_IO_FAILED", type(error).__name__) from error


def _derive_hmac_key(
    secret: bytes, salt: bytes, params: CipherParameters
) -> bytearray:
    masked_salt = bytearray(value ^ params.hmac_salt_mask for value in salt)
    try:
        return bytearray(
            hashlib.pbkdf2_hmac(
                params.hmac_algorithm,
                secret,
                masked_salt,
                params.hmac_kdf_iterations,
                dklen=params.key_size,
            )
        )
    finally:
        _zero(masked_salt)


def _page_authenticates(
    page: bytes,
    page_number: int,
    hmac_key: bytearray,
    params: CipherParameters,
) -> bool:
    offset = params.plaintext_header_size if page_number == 1 else 0
    data_end = params.page_size - params.reserve_size
    iv_end = data_end + params.iv_size
    mac_end = iv_end + params.hmac_size
    if len(page) != params.page_size or mac_end != params.page_size:
        return False
    expected = hmac.new(
        hmac_key,
        page[offset:data_end]
        + page[data_end:iv_end]
        + page_number.to_bytes(4, params.page_number_byteorder),
        params.hmac_algorithm,
    ).digest()
    return hmac.compare_digest(expected, page[iv_end:mac_end])


def _decrypt_page(
    page: bytes, page_number: int, secret: bytes, params: CipherParameters
) -> bytes:
    offset = params.plaintext_header_size if page_number == 1 else 0
    data_end = params.page_size - params.reserve_size
    iv = page[data_end : data_end + params.iv_size]
    plaintext = AES.new(secret, AES.MODE_CBC, iv).decrypt(page[offset:data_end])
    decoded = bytearray(params.page_size)
    if page_number == 1:
        decoded[: params.plaintext_header_size] = SQLITE_HEADER
    decoded[offset:data_end] = plaintext
    return bytes(decoded)


def _integrity_ok(path: Path, cancel: Event) -> bool:
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        connection.set_progress_handler(lambda: 1 if cancel.is_set() else 0, 1000)
        rows = connection.execute("PRAGMA integrity_check").fetchall()
        _check_cancel(cancel)
        return rows == [("ok",)]
    except sqlite3.Error:
        _check_cancel(cancel)
        return False
    finally:
        connection.close()


def _validated_paths(source: Path, target: Path) -> tuple[Path, Path]:
    try:
        source_path = source.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise DecodeError("SOURCE_NOT_FOUND") from error
    target_path = target.resolve(strict=False)
    snapshot_root = source_path.parent
    try:
        target_path.relative_to(snapshot_root)
    except ValueError as error:
        raise DecodeError("INVALID_TARGET") from error
    if target_path == source_path or target_path.is_dir():
        raise DecodeError("INVALID_TARGET")
    return source_path, target_path


def _check_cancel(cancel: Event) -> None:
    if cancel.is_set():
        raise DecodeError("CANCELLED")


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _zero(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0
