import hashlib
import os
import struct
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from wtx.media import (
    ImageDecodeError, decode_image_bytes, find_image_dat, find_local_file,
    safe_attachment_name,
)


def _v2(plain: bytes, key: bytes, xor_key: int = 0x37) -> bytes:
    aes_size = min(32, len(plain))
    head, rest = plain[:aes_size], plain[aes_size:]
    pad = 16 - len(head) % 16
    encrypted = AES.new(key, AES.MODE_ECB).encrypt(head + bytes([pad]) * pad)
    # Keep a small XOR tail so all three V2 segments are exercised.
    tail_size = min(2, len(rest))
    raw, tail = rest[:-tail_size] if tail_size else rest, rest[-tail_size:] if tail_size else b""
    return (b"\x07\x08V2\x08\x07" + struct.pack("<II", aes_size, tail_size) + b"\0"
            + encrypted + raw + bytes(value ^ xor_key for value in tail))


@pytest.mark.parametrize("plain,extension", [
    (b"\xff\xd8\xff" + b"jpeg-body" * 8 + b"\xff\xd9", "jpg"),
    (b"\x89PNG\r\n\x1a\n" + b"png-body" * 8, "png"),
    (b"GIF89a" + b"gif-body" * 8, "gif"),
    (b"RIFF\x00\x00\x00\x00WEBP" + b"webp-body" * 8, "webp"),
])
def test_v2_decoder_reconstructs_aes_raw_and_xor_segments(plain, extension):
    key = b"A1b2C3d4E5f6G7h8"
    decoded = decode_image_bytes(_v2(plain, key), image_key=key, xor_key=0x37)
    assert decoded.data == plain
    assert decoded.extension == extension
    assert decoded.decoder == "v2"


def test_v2_rejects_missing_or_wrong_key_and_malformed_lengths():
    plain = b"\xff\xd8\xff" + b"payload" * 10 + b"\xff\xd9"
    encoded = _v2(plain, b"A1b2C3d4E5f6G7h8")
    with pytest.raises(ImageDecodeError, match="IMAGE_KEY_REQUIRED"):
        decode_image_bytes(encoded)
    with pytest.raises(ImageDecodeError, match="IMAGE_FORMAT_INVALID"):
        decode_image_bytes(encoded, image_key=b"Z" * 16)
    damaged = encoded[:6] + struct.pack("<II", 2**32 - 1, 0) + encoded[14:]
    with pytest.raises(ImageDecodeError, match="IMAGE_CONTAINER_INVALID"):
        decode_image_bytes(damaged, image_key=b"A1b2C3d4E5f6G7h8")


def test_v1_fixed_aes_and_legacy_xor_are_dispatched():
    plain = b"\x89PNG\r\n\x1a\n" + b"body" * 20
    v1 = _v2(plain, b"cfcd208495d565ef").replace(b"V2", b"V1", 1)
    assert decode_image_bytes(v1, xor_key=0x37).data == plain
    legacy_key = 0x88
    legacy = bytes(value ^ legacy_key for value in plain)
    decoded = decode_image_bytes(legacy)
    assert decoded.data == plain
    assert decoded.decoder == "legacy_xor"


def test_image_locator_is_conversation_scoped_and_prefers_full_hd_thumb(tmp_path):
    chat = "room@chatroom"
    digest = "a" * 32
    img = tmp_path / "msg" / "attach" / hashlib.md5(chat.encode()).hexdigest() / "2026-09" / "Img"
    img.mkdir(parents=True)
    for suffix in ("_t", "_h", ""):
        (img / f"{digest}{suffix}.dat").write_bytes(suffix.encode() or b"full")
    found = find_image_dat(tmp_path, chat, digest, 1_789_000_000)
    assert found == img / f"{digest}.dat"
    (img / f"{digest}.dat").unlink()
    assert find_image_dat(tmp_path, chat, digest, 1_789_000_000).name.endswith("_h.dat")
    assert find_image_dat(tmp_path, "other", digest, 1_789_000_000) is None


def test_file_locator_requires_safe_basename_and_rejects_ambiguous_fallback(tmp_path):
    base = tmp_path / "msg" / "file"
    (base / "2026-09").mkdir(parents=True)
    (base / "2026-08").mkdir()
    expected = base / "2026-09" / "report.pdf"
    expected.write_bytes(b"pdf")
    (base / "2026-08" / "report.pdf").write_bytes(b"old")
    assert find_local_file(tmp_path, "report.pdf", 1_789_000_000) == expected
    assert safe_attachment_name("folder\\name.txt") == "name.txt"
    for unsafe in ("", ".", "..", "CON", "name. ", "a\0b"):
        with pytest.raises(ValueError):
            safe_attachment_name(unsafe)


def test_locators_reject_reparse_or_symlink_sources(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "msg"
    try:
        os.symlink(target, link, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    with pytest.raises(ValueError, match="MEDIA_SOURCE_UNSAFE"):
        find_local_file(tmp_path, "x.txt", 1_789_000_000)
