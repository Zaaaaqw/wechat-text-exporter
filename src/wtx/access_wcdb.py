"""Version-specific parsing for WCDB ``Config.Cipher`` objects.

This module only recognizes object metadata.  Database secrets remain mutable
buffers owned by the caller and are never rendered or logged here.
"""

from __future__ import annotations

import re
import struct
from typing import Iterable, Tuple


WCDB_CONFIG_MARKER = b"com.Tencent.WCDB.Config.Cipher"
WCDB_CIPHER_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
WCDB_CIPHER_OBJECT_OFFSET = 0x88
MAX_ENCODED_CIPHER_BYTES = 1024
MAX_POINTER_NODES = 4096

_POINTER_NODE = struct.Struct("<QQQ")
_CIPHER_VALUE = struct.Struct("<QQ")
_HEX_LITERAL = re.compile(rb"x'([0-9a-fA-F]{64,192})'")
_MIN_USER_POINTER = 0x10000
_MAX_USER_POINTER = 0x00007FFFFFFFFFFF


def canonical_user_pointer(value: int) -> bool:
    return _MIN_USER_POINTER <= value <= _MAX_USER_POINTER


def range_is_readable(address: int, size: int, regions: Iterable[object]) -> bool:
    if size <= 0 or not canonical_user_pointer(address):
        return False
    end = address + size
    if end <= address or end - 1 > _MAX_USER_POINTER:
        return False
    return any(
        region.address <= address and end <= region.address + region.size
        for region in regions
    )


class WcdbObjectScanner:
    """Find marker allocations and aligned ``(ptr, len, config_ptr)`` nodes."""

    def __init__(self) -> None:
        self._markers = set()
        self._nodes = set()
        self._tail = bytearray()
        self._next_address = None

    def feed(self, address: int, payload: bytes) -> None:
        if not payload:
            return
        if self._next_address != address:
            self.region_boundary()
        tail_size = len(self._tail)
        base = address - tail_size
        data = bytes(self._tail) + bytes(payload)
        start = 0
        while True:
            found = data.find(WCDB_CONFIG_MARKER, start)
            if found < 0:
                break
            marker_address = base + found
            if canonical_user_pointer(marker_address):
                self._markers.add(marker_address)
            start = found + 1

        first_aligned = (-base) % 8
        for offset in range(first_aligned, len(data) - _POINTER_NODE.size + 1, 8):
            marker_pointer, marker_size, config_pointer = _POINTER_NODE.unpack_from(
                data, offset
            )
            if (
                marker_size == len(WCDB_CONFIG_MARKER)
                and canonical_user_pointer(marker_pointer)
                and canonical_user_pointer(config_pointer)
                and len(self._nodes) < MAX_POINTER_NODES
            ):
                self._nodes.add((marker_pointer, config_pointer))

        keep = min(len(data), _POINTER_NODE.size - 1)
        self._clear_tail()
        self._tail.extend(data[-keep:])
        self._next_address = address + len(payload)

    def config_pointers(self) -> Tuple[int, ...]:
        return tuple(
            sorted(
                config_pointer
                for marker_pointer, config_pointer in self._nodes
                if marker_pointer in self._markers
            )
        )

    def region_boundary(self) -> None:
        self._clear_tail()
        self._next_address = None

    def clear(self) -> None:
        self.region_boundary()
        self._markers.clear()
        self._nodes.clear()

    def _clear_tail(self) -> None:
        for index in range(len(self._tail)):
            self._tail[index] = 0
        self._tail.clear()


def unpack_cipher_value(payload: bytes) -> Tuple[int, int] | None:
    if len(payload) != _CIPHER_VALUE.size:
        return None
    data_pointer, data_size = _CIPHER_VALUE.unpack(payload)
    if not canonical_user_pointer(data_pointer):
        return None
    if data_size <= 0 or data_size > MAX_ENCODED_CIPHER_BYTES:
        return None
    return data_pointer, data_size


def decode_cipher_literals(encoded: bytearray) -> Tuple[bytearray, ...]:
    """XOR in place and return only syntactically valid even-length literals."""

    for index in range(len(encoded)):
        encoded[index] ^= WCDB_CIPHER_XOR_MASK[index % len(WCDB_CIPHER_XOR_MASK)]
    candidates = []
    for match in _HEX_LITERAL.finditer(encoded):
        raw_hex = match.group(1)
        if len(raw_hex) % 2:
            continue
        try:
            candidates.append(bytearray.fromhex(raw_hex.decode("ascii")))
        except ValueError:
            continue
    return tuple(candidates)
