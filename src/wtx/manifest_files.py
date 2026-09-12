"""Race-aware file inspection primitives for delivery manifests."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
from typing import BinaryIO, Callable, Iterable

from .pipeline import _is_reparse


MIB = 1024 * 1024
HASH_CHUNK_BYTES = MIB
MAX_EXPORT_BYTES = 8 * 1024 * MIB


def safe_relative(value: object) -> tuple[str, ...]:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ValueError("unsafe relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("unsafe relative path")
    if path.as_posix() != value:
        raise ValueError("unsafe relative path")
    return path.parts


def _identity(info: os.stat_result) -> tuple[object, ...]:
    return (
        getattr(info, "st_dev", None),
        getattr(info, "st_ino", None),
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_mode,
        getattr(info, "st_nlink", None),
        getattr(info, "st_file_attributes", 0),
    )


def parent_identities(path: Path) -> tuple[tuple[str, object, object], ...]:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    found = []
    for part in absolute.parts[1:-1]:
        current /= part
        info = os.lstat(current)
        if not stat.S_ISDIR(info.st_mode) or _is_reparse(current):
            raise ValueError("unsafe parent")
        found.append((os.path.normcase(str(current)), info.st_dev, info.st_ino))
    return tuple(found)


def _hash_stream(source: BinaryIO) -> str:
    digest = hashlib.sha256()
    while True:
        chunk = source.read(HASH_CHUNK_BYTES)
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)


def _file_state(path: Path, maximum: int) -> tuple[object, ...]:
    parents = parent_identities(path)
    info = os.lstat(path)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or bool(getattr(info, "st_file_attributes", 0) & 0x400)
        or info.st_size > maximum
    ):
        raise ValueError("unsafe file")
    return parents, _identity(info)


def batch_mismatches(
    entries: Iterable[tuple[str, Path, str, int]],
    *,
    maximum: int = MAX_EXPORT_BYTES,
) -> tuple[str, ...]:
    """Revalidate a whole set so a later read cannot hide an earlier mutation."""

    items = tuple(entries)
    before, mismatched = {}, set()
    for name, path, _digest, _size in items:
        try:
            before[name] = _file_state(path, maximum)
        except (OSError, ValueError):
            mismatched.add(name)
    for name, path, expected_digest, expected_size in items:
        if name in mismatched:
            continue
        try:
            digest, size, _ = read_verified(path, maximum=maximum)
            if digest != expected_digest or size != expected_size:
                mismatched.add(name)
        except (OSError, ValueError):
            mismatched.add(name)
    for name, path, _digest, _size in items:
        if name in mismatched:
            continue
        try:
            if before[name] != _file_state(path, maximum):
                mismatched.add(name)
        except (OSError, ValueError):
            mismatched.add(name)
    return tuple(name for name, *_rest in items if name in mismatched)


def read_verified(
    path: Path,
    parser: Callable[[BinaryIO], object] | None = None,
    *,
    maximum: int = MAX_EXPORT_BYTES,
) -> tuple[str, int, object | None]:
    """Hash and optionally parse one regular single-link file through one handle."""

    path = Path(os.path.abspath(path))
    parents = parent_identities(path)
    before = os.lstat(path)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or bool(getattr(before, "st_file_attributes", 0) & 0x400)
        or before.st_size > maximum
    ):
        raise ValueError("unsafe file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        opened = os.fstat(source.fileno())
        linked = os.lstat(path)
        if _identity(before) != _identity(opened) or _identity(opened) != _identity(linked):
            raise ValueError("file identity changed")
        first = _hash_stream(source)
        source.seek(0)
        parsed = None if parser is None else parser(source)
        source.seek(0)
        second = _hash_stream(source)
        final = os.fstat(source.fileno())
    after = os.lstat(path)
    if (
        first != second
        or _identity(opened) != _identity(final)
        or _identity(final) != _identity(after)
        or parents != parent_identities(path)
    ):
        raise ValueError("file identity changed")
    return first, before.st_size, parsed
