"""Bounded local image decoding and attachment-file location.

This module has no process-memory or network side effects.  Callers supply any
V2 image key as short-lived bytes and receive only decoded bytes plus a public
format label.  Source paths are deliberately absent from result objects.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import stat
import struct

from Crypto.Cipher import AES


V1_MAGIC = b"\x07\x08V1\x08\x07"
V2_MAGIC = b"\x07\x08V2\x08\x07"
HEADER_SIZE = 15
MAX_IMAGE_BYTES = 2 * 1024 * 1024 * 1024
SHANGHAI = timezone(timedelta(hours=8), "Asia/Shanghai")
_FORMATS = (
    (b"\xff\xd8\xff", "jpg"),
    (b"\x89PNG", "png"),
    (b"GIF", "gif"),
    (b"wxgf", "wxgf"),
    (b"BM", "bmp"),
    (b"II*\x00", "tif"),
)
_RESERVED_WINDOWS_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
     *(f"LPT{i}" for i in range(1, 10))}
)


class ImageDecodeError(ValueError):
    """A fixed public decoder code, without a private path or key."""


@dataclass(frozen=True)
class DecodedImage:
    data: bytes
    extension: str
    decoder: str


def _format(data: bytes) -> str | None:
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return next((extension for magic, extension in _FORMATS if data.startswith(magic)), None)


def _decode_structured(data: bytes, key: bytes, xor_key: int) -> bytes:
    if len(data) < HEADER_SIZE or len(data) > MAX_IMAGE_BYTES or len(key) != 16:
        raise ImageDecodeError("IMAGE_CONTAINER_INVALID")
    aes_size, xor_size = struct.unpack_from("<II", data, 6)
    aligned_size = aes_size + (16 - aes_size % 16)
    aes_end = HEADER_SIZE + aligned_size
    raw_end = len(data) - xor_size
    if aes_size <= 0 or aes_end > raw_end or raw_end < HEADER_SIZE:
        raise ImageDecodeError("IMAGE_CONTAINER_INVALID")
    encrypted = data[HEADER_SIZE:aes_end]
    if not encrypted or len(encrypted) % 16:
        raise ImageDecodeError("IMAGE_CONTAINER_INVALID")
    plain = AES.new(key, AES.MODE_ECB).decrypt(encrypted)
    padding = plain[-1] if plain else 0
    if padding not in range(1, 17) or plain[-padding:] != bytes([padding]) * padding:
        raise ImageDecodeError("IMAGE_FORMAT_INVALID")
    first = plain[:-padding]
    # aes_size describes unpadded bytes. A mismatch means a malformed header.
    if len(first) != aes_size:
        raise ImageDecodeError("IMAGE_CONTAINER_INVALID")
    raw = data[aes_end:raw_end]
    tail = bytes(value ^ xor_key for value in data[raw_end:])
    return first + raw + tail


def decode_image_bytes(
    data: bytes, *, image_key: bytes | None = None, xor_key: int = 0x88
) -> DecodedImage:
    """Decode a local WeChat image container after strict format validation."""

    payload = bytes(data)
    if not payload or len(payload) > MAX_IMAGE_BYTES or xor_key not in range(256):
        raise ImageDecodeError("IMAGE_CONTAINER_INVALID")
    if payload.startswith((V1_MAGIC, V2_MAGIC)):
        if payload.startswith(V2_MAGIC):
            if image_key is None:
                raise ImageDecodeError("IMAGE_KEY_REQUIRED")
            key, decoder = bytes(image_key), "v2"
        else:
            key, decoder = b"cfcd208495d565ef", "v1_aes"
        result = _decode_structured(payload, key, xor_key)
    else:
        result, decoder = b"", "legacy_xor"
        first = payload[0]
        magics = tuple(magic for magic, _extension in _FORMATS) + (b"RIFF",)
        for magic in magics:
            candidate = first ^ magic[0]
            decoded_prefix = bytes(value ^ candidate for value in payload[: len(magic)])
            if decoded_prefix == magic:
                result = bytes(value ^ candidate for value in payload)
                break
        if not result:
            raise ImageDecodeError("IMAGE_CONTAINER_UNSUPPORTED")
    extension = _format(result)
    if extension is None:
        raise ImageDecodeError("IMAGE_FORMAT_INVALID")
    return DecodedImage(result, extension, decoder)


def safe_attachment_name(value: str) -> str:
    """Return a portable basename or reject path/control/device-name tricks."""

    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("ATTACHMENT_NAME_INVALID")
    name = value.replace("\\", "/").rsplit("/", 1)[-1]
    if (
        name in ("", ".", "..")
        or name != name.rstrip(" .")
        or any(ord(char) < 32 or char in '<>:"/\\|?*' for char in name)
        or name.split(".", 1)[0].upper() in _RESERVED_WINDOWS_NAMES
        or len(name.encode("utf-8")) > 1024
    ):
        raise ValueError("ATTACHMENT_NAME_INVALID")
    return name


def _is_reparse(path: Path) -> bool:
    info = os.lstat(path)
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & 0x400
    )


def _safe_child(root: Path, *parts: str) -> Path | None:
    """Resolve only ordinary directory components below an ordinary root."""

    current = Path(os.path.abspath(root))
    if not current.is_dir() or _is_reparse(current):
        raise ValueError("MEDIA_SOURCE_UNSAFE")
    for part in parts:
        candidate = current / part
        if not candidate.exists():
            return None
        if _is_reparse(candidate):
            raise ValueError("MEDIA_SOURCE_UNSAFE")
        current = candidate
    return current


def _regular(path: Path) -> bool:
    try:
        info = os.lstat(path)
        return stat.S_ISREG(info.st_mode) and not _is_reparse(path)
    except OSError:
        return False


def _months(timestamp: int) -> tuple[str, ...]:
    try:
        at = datetime.fromtimestamp(
            int(timestamp) / 1000 if abs(int(timestamp)) >= 10**11 else int(timestamp),
            SHANGHAI,
        )
    except (OSError, OverflowError, TypeError, ValueError):
        return ()
    values = (at, at - timedelta(days=31), at + timedelta(days=31))
    return tuple(dict.fromkeys(value.strftime("%Y-%m") for value in values))


def find_image_dat(
    account_root: Path, conversation_id: str, resource_md5: str, sent_at: int
) -> Path | None:
    """Locate only the named conversation's full/HD/thumbnail image container."""

    if not isinstance(conversation_id, str) or not conversation_id:
        raise ValueError("CONVERSATION_INVALID")
    digest = resource_md5.casefold()
    if len(digest) != 32 or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("RESOURCE_MD5_INVALID")
    attach = _safe_child(Path(account_root), "msg", "attach")
    if attach is None:
        return None
    chat_hash = hashlib.md5(conversation_id.encode("utf-8")).hexdigest()
    chat = _safe_child(attach, chat_hash)
    if chat is None:
        return None
    attempted = set()
    month_names = list(_months(sent_at))
    for entry in sorted(chat.iterdir(), key=lambda item: item.name.casefold()):
        if entry.name not in month_names:
            month_names.append(entry.name)
    for month in month_names:
        if month in attempted:
            continue
        attempted.add(month)
        image_dir = _safe_child(chat, month, "Img")
        if image_dir is None or not image_dir.is_dir():
            continue
        for suffix in ("", "_h", "_t"):
            candidate = image_dir / (digest + suffix + ".dat")
            if _regular(candidate):
                return candidate
    return None


def find_local_file(account_root: Path, original_name: str, sent_at: int) -> Path | None:
    """Locate one unambiguous local file, preferring the message month."""

    name = safe_attachment_name(original_name)
    base = _safe_child(Path(account_root), "msg", "file")
    if base is None:
        return None
    for month in _months(sent_at):
        folder = _safe_child(base, month)
        if folder is not None:
            candidate = folder / name
            if _regular(candidate):
                return candidate
    matches = []
    for folder in sorted(base.iterdir(), key=lambda item: item.name.casefold()):
        if _is_reparse(folder):
            raise ValueError("MEDIA_SOURCE_UNSAFE")
        if folder.is_dir():
            candidate = folder / name
            if _regular(candidate):
                matches.append(candidate)
    return matches[0] if len(matches) == 1 else None
