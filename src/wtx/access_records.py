"""Bounded record scanning and deterministic candidate collection."""

from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .access_model import AccessDiagnostic


CONFIG_CIPHER_MAGIC = b"Config.Cipher\x00"
_RECORD_HEADER = struct.Struct("<HH")
_MAX_PATH_BYTES = 4096
_MAX_CANDIDATE_BYTES = 4096


def zeroize(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


class CipherRecordScanner:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def feed(self, payload: bytes):
        self._buffer.extend(payload)
        records = []
        magic_length = len(CONFIG_CIPHER_MAGIC)
        while True:
            start = self._buffer.find(CONFIG_CIPHER_MAGIC)
            if start < 0:
                discard = max(0, len(self._buffer) - magic_length + 1)
                self._discard(discard)
                break
            if start:
                self._discard(start)
            header_end = magic_length + _RECORD_HEADER.size
            if len(self._buffer) < header_end:
                break
            path_size, candidate_size = _RECORD_HEADER.unpack_from(
                self._buffer, magic_length
            )
            if path_size > _MAX_PATH_BYTES or candidate_size > _MAX_CANDIDATE_BYTES:
                self._discard(1)
                continue
            record_end = header_end + path_size + candidate_size
            if len(self._buffer) < record_end:
                break
            path_bytes = bytes(self._buffer[header_end : header_end + path_size])
            candidate = bytearray(self._buffer[header_end + path_size : record_end])
            try:
                raw_path = path_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raw_path = None
            self._discard(record_end)
            records.append((raw_path, candidate))
        return tuple(records)

    def region_boundary(self) -> None:
        self.clear()

    def clear(self) -> None:
        zeroize(self._buffer)
        self._buffer.clear()

    def _discard(self, count: int) -> None:
        for index in range(count):
            self._buffer[index] = 0
        del self._buffer[:count]


@dataclass(repr=False)
class CandidateGroup:
    database_path: Path
    relative_path: str
    candidates: List[bytearray] = field(default_factory=list)
    record_count: int = 0


class CandidateCollection:
    """Own mutable candidates until deterministic verification completes."""

    def __init__(
        self,
        account_root: Path,
        zeroizer: Callable[[bytearray], None] = zeroize,
    ) -> None:
        self._root = Path(account_root).resolve()
        self._zeroize = zeroizer
        self._groups: Dict[str, CandidateGroup] = {}
        self._diagnostics: List[AccessDiagnostic] = []

    def add(self, raw_path: Optional[str], candidate: bytearray) -> None:
        retained = False
        try:
            location = _database_location(raw_path, self._root)
            if isinstance(location, str):
                self._diagnostics.append(AccessDiagnostic(location))
                return
            database_path, relative_path = location
            group = self._groups.get(relative_path)
            if group is None:
                group = CandidateGroup(database_path, relative_path)
                self._groups[relative_path] = group
            group.record_count += 1
            if len(candidate) != 32:
                self._diagnostics.append(
                    AccessDiagnostic("INVALID_CANDIDATE_LENGTH", relative_path)
                )
                return
            if any(
                hmac.compare_digest(existing, candidate)
                for existing in group.candidates
            ):
                return
            group.candidates.append(candidate)
            retained = True
        finally:
            if not retained:
                self._zeroize(candidate)

    def groups(self) -> Tuple[CandidateGroup, ...]:
        ordered = []
        for relative_path in sorted(self._groups):
            group = self._groups[relative_path]
            group.candidates.sort()
            ordered.append(group)
        return tuple(ordered)

    def diagnostics(self) -> Tuple[AccessDiagnostic, ...]:
        diagnostics = list(self._diagnostics)
        diagnostics.extend(
            AccessDiagnostic("DUPLICATE_CANDIDATE", group.relative_path)
            for group in self._groups.values()
            if group.record_count > 1
        )
        return tuple(diagnostics)

    def clear(self) -> None:
        for group in self._groups.values():
            for candidate in group.candidates:
                self._zeroize(candidate)
            group.candidates.clear()
        self._groups.clear()


def _database_location(raw_path: Optional[str], root: Path):
    if raw_path is None or not raw_path or "\x00" in raw_path:
        return "INVALID_RECORD_PATH"
    untrusted = Path(raw_path)
    candidate = untrusted if untrusted.is_absolute() else root / untrusted
    try:
        resolved = candidate.resolve()
        relative = resolved.relative_to(root)
    except (OSError, ValueError):
        return "PATH_OUTSIDE_ACCOUNT"
    return resolved, relative.as_posix()
