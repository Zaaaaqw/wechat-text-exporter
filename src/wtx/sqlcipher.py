"""Verify and decode authenticated database pages from a snapshot."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import stat
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock
from typing import Optional

from Crypto.Cipher import AES


SQLITE_HEADER = b"SQLite format 3\x00"
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24
WAL_VERSION = 3_007_000
_WAL_CHECKSUM_ORDERS = {0x377F0682: "little", 0x377F0683: "big"}
_PUBLISH_LOCK = Lock()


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
    allow_nonfirst_auth_mismatch_with_integrity_check: bool = False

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
        if self.key_size not in (16, 24, 32):
            raise ValueError("unsupported AES key size")
        if self.iv_size != AES.block_size:
            raise ValueError("IV size must match the AES block size")
        if not (
            self.plaintext_header_size == len(SQLITE_HEADER) == self.salt_size
        ):
            raise ValueError("salt must replace the plaintext header")
        if self.page_size <= self.reserve_size + self.plaintext_header_size:
            raise ValueError("page contains no encrypted payload")
        if self.hmac_salt_mask not in range(256):
            raise ValueError("HMAC salt mask must be one byte")
        if self.page_number_byteorder not in ("little", "big"):
            raise ValueError("unsupported page number byte order")
        if not isinstance(
            self.allow_nonfirst_auth_mismatch_with_integrity_check, bool
        ):
            raise ValueError("authentication mismatch policy must be boolean")
        try:
            digest_size = hashlib.new(self.hmac_algorithm).digest_size
        except (TypeError, ValueError) as error:
            raise ValueError("unsupported HMAC algorithm") from error
        if digest_size != self.hmac_size:
            raise ValueError("HMAC size does not match its algorithm")
        data_end = self.page_size - self.reserve_size
        if data_end % AES.block_size or (
            data_end - self.plaintext_header_size
        ) % AES.block_size:
            raise ValueError("all encrypted page payloads must be block aligned")


class Wechat411159Adapter:
    """Independent candidate parameters; authenticated live acceptance pending."""

    version = "4.1.15.9"
    parameters = CipherParameters(
        page_size=4096, key_size=32, salt_size=16, iv_size=16, hmac_size=64,
        reserve_size=80, hmac_kdf_iterations=2, hmac_algorithm="sha512",
        plaintext_header_size=16, hmac_salt_mask=0x3A,
        page_number_byteorder="little",
    )


class Wechat411156Adapter:
    """Independent .15.6 candidate parameters; live authentication pending."""

    version = "4.1.15.6"
    parameters = CipherParameters(
        page_size=4096, key_size=32, salt_size=16, iv_size=16, hmac_size=64,
        reserve_size=80, hmac_kdf_iterations=2, hmac_algorithm="sha512",
        plaintext_header_size=16, hmac_salt_mask=0x3A,
        page_number_byteorder="little",
        allow_nonfirst_auth_mismatch_with_integrity_check=True,
    )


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


class Wechat411365Adapter:
    """4.1.13.65 page profile, separately authenticated on 31 live databases."""

    version = "4.1.13.65"
    parameters = Wechat411363Adapter.parameters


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
    *,
    merge_wal: bool = True,
) -> None:
    """Decode one authenticated database; WAL merging is on by default."""

    temporary = None
    hmac_key = None
    try:
        if len(secret) != params.key_size:
            raise DecodeError("INVALID_SECRET")
        source_path, target_path = _validated_paths(Path(source), Path(target))
        _check_cancel(cancel)
        file_size = source_path.stat().st_size
        if file_size == 0 or file_size % params.page_size:
            raise DecodeError("TRUNCATED_PAGE")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = _new_temp_path(target_path)
        with source_path.open("rb") as input_stream:
            first_page = input_stream.read(params.page_size)
            salt = first_page[: params.salt_size]
            hmac_key = _derive_hmac_key(secret, salt, params)
            with temporary.open("r+b") as output_stream:
                physical_page_count = file_size // params.page_size
                logical_page_count = physical_page_count
                page_number = 1
                page = first_page
                while page:
                    _check_cancel(cancel)
                    if len(page) != params.page_size:
                        raise DecodeError("TRUNCATED_PAGE")
                    authenticated = _page_authenticates(
                        page, page_number, hmac_key, params
                    )
                    if not authenticated and (
                        page_number == 1
                        or not params.allow_nonfirst_auth_mismatch_with_integrity_check
                    ):
                        raise DecodeError(
                            "AUTHENTICATION_FAILED", "page={}".format(page_number)
                        )
                    decoded_page = _decrypt_page(
                        page, page_number, secret, params
                    )
                    if page_number == 1:
                        if not decoded_page.startswith(SQLITE_HEADER):
                            raise DecodeError("SQLITE_HEADER_INVALID")
                        declared_pages = int.from_bytes(
                            decoded_page[28:32], "big"
                        )
                        if declared_pages > physical_page_count:
                            raise DecodeError("DATABASE_PAGE_COUNT_INVALID")
                        if declared_pages > 0:
                            logical_page_count = declared_pages
                    output_stream.write(decoded_page)
                    if page_number >= logical_page_count:
                        break
                    page_number += 1
                    page = input_stream.read(params.page_size)
                if merge_wal:
                    _merge_wal(
                        source_path,
                        output_stream,
                        secret,
                        salt,
                        hmac_key,
                        params,
                        cancel,
                    )
                output_stream.flush()
                os.fsync(output_stream.fileno())
        _check_cancel(cancel)
        if not _integrity_ok(temporary, cancel):
            raise DecodeError("INTEGRITY_CHECK_FAILED")
        _check_cancel(cancel)
        with _PUBLISH_LOCK:
            os.replace(str(temporary), str(target_path))
        temporary = None
    except DecodeError as error:
        cleanup_error = _cleanup_owned(temporary)
        if cleanup_error is not None:
            raise DecodeError("CLEANUP_FAILED", cleanup_error) from error
        raise
    except (OSError, sqlite3.Error, TypeError, ValueError) as error:
        cleanup_error = _cleanup_owned(temporary)
        if cleanup_error is not None:
            raise DecodeError("CLEANUP_FAILED", cleanup_error) from error
        code = "CRYPTO_FAILED" if isinstance(error, ValueError) else "DECODE_IO_FAILED"
        raise DecodeError(code, type(error).__name__) from error
    finally:
        if hmac_key is not None:
            _zero(hmac_key)


def _merge_wal(
    source: Path,
    decoded,
    secret: bytes,
    main_salt: bytes,
    hmac_key: bytearray,
    params: CipherParameters,
    cancel: Event,
) -> None:
    wal_path = source.with_name(source.name + "-wal")
    try:
        wal_state = wal_path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(wal_state.st_mode) or not stat.S_ISREG(wal_state.st_mode):
        raise DecodeError("WAL_HEADER_INVALID")
    if wal_state.st_size == 0:
        return
    frame_size = WAL_FRAME_HEADER_SIZE + params.page_size
    if wal_state.st_size < WAL_HEADER_SIZE:
        raise DecodeError("WAL_TRUNCATED")
    payload_size = wal_state.st_size - WAL_HEADER_SIZE
    frame_count = payload_size // frame_size
    has_partial_frame = payload_size % frame_size != 0
    base_pages = decoded.tell() // params.page_size
    max_pages = base_pages + frame_count
    with wal_path.open("rb") as wal_stream:
        header = wal_stream.read(WAL_HEADER_SIZE)
        if len(header) != WAL_HEADER_SIZE:
            raise DecodeError("WAL_TRUNCATED")
        magic, version, page_size = struct.unpack(">III", header[:12])
        checksum_order = _WAL_CHECKSUM_ORDERS.get(magic)
        if checksum_order is None:
            raise DecodeError("WAL_HEADER_INVALID")
        if version != WAL_VERSION:
            raise DecodeError("WAL_UNSUPPORTED")
        if page_size != params.page_size:
            raise DecodeError("WAL_PAGE_SIZE_MISMATCH")
        checksum = _wal_checksum(header[:24], (0, 0), checksum_order)
        if checksum != struct.unpack(">II", header[24:32]):
            raise DecodeError("WAL_CHECKSUM_FAILED", "header")
        wal_salt = header[16:24]
        with tempfile.TemporaryFile(
            mode="w+b", dir=str(Path(decoded.name).parent), prefix=".wtx-wal-"
        ) as staged:
            staged_count = 0
            valid_frames = 0
            for frame_index in range(1, frame_count + 1):
                _check_cancel(cancel)
                frame_header = wal_stream.read(WAL_FRAME_HEADER_SIZE)
                page = wal_stream.read(params.page_size)
                if (
                    len(frame_header) != WAL_FRAME_HEADER_SIZE
                    or len(page) != params.page_size
                ):
                    if valid_frames == 0:
                        raise DecodeError("WAL_TRUNCATED")
                    break
                page_number, commit_size = struct.unpack(">II", frame_header[:8])
                salt_matches = frame_header[8:16] == wal_salt
                next_checksum = _wal_checksum(
                    frame_header[:8] + page, checksum, checksum_order
                )
                checksum_matches = next_checksum == struct.unpack(
                    ">II", frame_header[16:24]
                )
                # A reset WAL can retain preallocated bytes from its previous
                # generation. SQLite recovery treats an invalid first frame as
                # an empty valid prefix. Requiring both independent checks to
                # fail avoids hiding a one-field corruption.
                if frame_index == 1 and not salt_matches and not checksum_matches:
                    return
                if not salt_matches:
                    if valid_frames == 0:
                        raise DecodeError(
                            "WAL_SALT_MISMATCH", "frame={}".format(frame_index)
                        )
                    break
                if not checksum_matches:
                    if valid_frames == 0:
                        raise DecodeError(
                            "WAL_CHECKSUM_FAILED", "frame={}".format(frame_index)
                        )
                    break
                checksum = next_checksum
                valid_frames += 1
                if page_number == 0 or page_number > max_pages:
                    raise DecodeError("WAL_PAGE_INVALID", "frame={}".format(frame_index))
                if page_number == 1 and page[: params.salt_size] != main_salt:
                    raise DecodeError("WAL_SALT_MISMATCH", "database-page=1")
                if not _page_authenticates(page, page_number, hmac_key, params):
                    raise DecodeError(
                        "WAL_AUTHENTICATION_FAILED", "frame={}".format(frame_index)
                    )
                staged.write(struct.pack(">I", page_number))
                staged.write(_decrypt_page(page, page_number, secret, params))
                staged_count += 1
                if commit_size:
                    if commit_size > max_pages:
                        raise DecodeError(
                            "WAL_PAGE_INVALID", "commit={}".format(frame_index)
                        )
                    _apply_staged_pages(staged, staged_count, decoded, params, cancel)
                    decoded.truncate(commit_size * params.page_size)
                    decoded.seek(0, os.SEEK_END)
                    staged.seek(0)
                    staged.truncate(0)
                    staged_count = 0
            if has_partial_frame and valid_frames == 0:
                raise DecodeError("WAL_TRUNCATED")


def _apply_staged_pages(staged, count, decoded, params, cancel) -> None:
    staged.seek(0)
    for _ in range(count):
        _check_cancel(cancel)
        page_number_raw = staged.read(4)
        page = staged.read(params.page_size)
        if len(page_number_raw) != 4 or len(page) != params.page_size:
            raise DecodeError("WAL_TRUNCATED")
        page_number = int.from_bytes(page_number_raw, "big")
        decoded.seek((page_number - 1) * params.page_size)
        decoded.write(page)


def _wal_checksum(data, initial, byteorder):
    if len(data) % 8:
        raise DecodeError("WAL_HEADER_INVALID")
    first, second = initial
    for offset in range(0, len(data), 8):
        word1 = int.from_bytes(data[offset : offset + 4], byteorder)
        word2 = int.from_bytes(data[offset + 4 : offset + 8], byteorder)
        first = (first + word1 + second) & 0xFFFFFFFF
        second = (second + word2 + first) & 0xFFFFFFFF
    return first, second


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
    connection = sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True
    )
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
    if not source_path.is_file():
        raise DecodeError("SOURCE_NOT_FOUND")
    try:
        target_path = target.resolve(strict=False)
    except (OSError, RuntimeError) as error:
        raise DecodeError("INVALID_TARGET") from error
    snapshot_root = source_path.parent
    try:
        target_path.relative_to(snapshot_root)
    except ValueError as error:
        raise DecodeError("INVALID_TARGET") from error
    wal_path = source_path.with_name(source_path.name + "-wal")
    if target_path in (source_path, wal_path) or target_path.is_dir():
        raise DecodeError("INVALID_TARGET")
    return source_path, target_path


def _check_cancel(cancel: Event) -> None:
    if cancel.is_set():
        raise DecodeError("CANCELLED")


def _new_temp_path(target: Path) -> Path:
    descriptor, name = tempfile.mkstemp(
        dir=str(target.parent), prefix=".{}-".format(target.name), suffix=".decoding"
    )
    try:
        os.close(descriptor)
    except OSError:
        try:
            Path(name).unlink()
        except OSError:
            pass
        raise
    return Path(name)


def _cleanup_owned(path: Optional[Path]) -> Optional[str]:
    if path is None:
        return None
    try:
        path.unlink()
        return None
    except FileNotFoundError:
        return None
    except OSError as error:
        return type(error).__name__


def _zero(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0
