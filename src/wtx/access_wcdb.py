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
MAX_MARKER_ALLOCATIONS = 256

_CIPHER_VALUE = struct.Struct("<QQ")
_HEX_LITERAL = re.compile(rb"x'([0-9a-fA-F]{64,192})'")
_NODE_SIZE = 0x30
_NODE_MARKER_POINTER_OFFSET = 0x10
_NODE_MARKER_SIZE_OFFSET = 0x18
_NODE_CONFIG_POINTER_OFFSET = 0x28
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
    """Find marker allocations, then locate referencing nodes in a second pass."""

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
            if (
                canonical_user_pointer(marker_address)
                and len(self._markers) < MAX_MARKER_ALLOCATIONS
            ):
                self._markers.add(marker_address)
            start = found + 1
        keep = min(len(data), len(WCDB_CONFIG_MARKER) - 1)
        self._clear_tail()
        self._tail.extend(data[-keep:])
        self._next_address = address + len(payload)

    def begin_node_scan(self) -> None:
        self.region_boundary()

    def feed_nodes(self, address: int, payload: bytes) -> None:
        if not payload or not self._markers:
            return
        if self._next_address != address:
            self.region_boundary()
        tail_size = len(self._tail)
        base = address - tail_size
        data = bytes(self._tail) + bytes(payload)
        for marker_pointer in self._markers:
            needle = struct.pack("<Q", marker_pointer)
            start = 0
            while len(self._nodes) < MAX_POINTER_NODES:
                found = data.find(needle, start)
                if found < 0:
                    break
                absolute = base + found
                node_start = absolute - _NODE_MARKER_POINTER_OFFSET
                required_end = found + (
                    _NODE_CONFIG_POINTER_OFFSET - _NODE_MARKER_POINTER_OFFSET + 8
                )
                if node_start % 8 == 0 and required_end <= len(data):
                    marker_size = struct.unpack_from(
                        "<Q",
                        data,
                        found + _NODE_MARKER_SIZE_OFFSET
                        - _NODE_MARKER_POINTER_OFFSET,
                    )[0]
                    config_pointer = struct.unpack_from(
                        "<Q",
                        data,
                        found + _NODE_CONFIG_POINTER_OFFSET
                        - _NODE_MARKER_POINTER_OFFSET,
                    )[0]
                    if (
                        marker_size == len(WCDB_CONFIG_MARKER)
                        and canonical_user_pointer(config_pointer)
                    ):
                        self._nodes.add((marker_pointer, config_pointer))
                start = found + 1
        keep = min(len(data), _NODE_SIZE - 1)
        self._clear_tail()
        self._tail.extend(data[-keep:])
        self._next_address = address + len(payload)

    def marker_addresses(self) -> Tuple[int, ...]:
        return tuple(sorted(self._markers))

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
    """XOR in place and extract the leading 32-byte key from each literal."""

    for index in range(len(encoded)):
        encoded[index] ^= WCDB_CIPHER_XOR_MASK[index % len(WCDB_CIPHER_XOR_MASK)]
    candidates = []
    for match in _HEX_LITERAL.finditer(encoded):
        start, _end = match.span(1)
        candidate = bytearray(32)
        for index in range(32):
            high = _hex_nibble(encoded[start + index * 2])
            low = _hex_nibble(encoded[start + index * 2 + 1])
            candidate[index] = (high << 4) | low
        candidates.append(candidate)
    return tuple(candidates)


def _hex_nibble(value: int) -> int:
    if 48 <= value <= 57:
        return value - 48
    if 65 <= value <= 70:
        return value - 55
    return value - 87
