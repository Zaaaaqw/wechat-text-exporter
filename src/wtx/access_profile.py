"""Collection helpers for the 4.1.13.63 WCDB access profile."""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
from pathlib import Path

from .access_model import AccessDiagnostic, AccessMaterial, AccessOutcome
from .access_wcdb import (
    WCDB_CIPHER_OBJECT_OFFSET,
    decode_cipher_literals,
    range_is_readable,
    unpack_cipher_value,
)
from .privacy import SecretBytes


DATABASE_HEADER_BYTES = 4096
MAX_DATABASE_FILES = 4096


def read_object_candidates(
    process,
    regions,
    config_pointers,
    remaining_bytes,
    runtime_check,
    zeroize,
):
    candidates = []
    consumed = 0

    def read_exact(address, size):
        nonlocal consumed
        if not range_is_readable(address, size, regions):
            return None
        if size > remaining_bytes - consumed:
            return None
        payload = process.read(address, size)[:size]
        consumed += len(payload)
        return payload if len(payload) == size else None

    for config_pointer in config_pointers:
        interruption = runtime_check()
        if interruption is not None:
            return candidates, consumed, interruption
        descriptor = read_exact(
            config_pointer + WCDB_CIPHER_OBJECT_OFFSET + 0x08, 16
        )
        value = unpack_cipher_value(descriptor) if descriptor is not None else None
        if value is None:
            continue
        data_pointer, data_size = value
        encoded_payload = read_exact(data_pointer, data_size)
        if encoded_payload is None:
            continue
        encoded = bytearray(encoded_payload)
        try:
            for candidate in decode_cipher_literals(encoded):
                if len(candidate) != 32 or any(
                    hmac.compare_digest(candidate, existing)
                    for existing in candidates
                ):
                    zeroize(candidate)
                else:
                    candidates.append(candidate)
        finally:
            zeroize(encoded)
    return candidates, consumed, None


def verify_object_candidates(
    discovery,
    candidates,
    verifier,
    runtime_check,
    accepted,
    fingerprints,
    diagnostics,
):
    interruption = runtime_check()
    if interruption is not None:
        return interruption
    databases, interruption = _database_files(
        discovery.db_storage, discovery.account_root, runtime_check
    )
    if interruption is not None:
        return interruption
    matches = {relative_path: [] for _path, relative_path in databases}
    pages = []
    for database, relative_path in databases:
        interruption = runtime_check()
        if interruption is not None:
            return interruption
        try:
            with database.open("rb") as stream:
                pages.append((stream.read(DATABASE_HEADER_BYTES), relative_path))
        except OSError:
            continue
        interruption = runtime_check()
        if interruption is not None:
            return interruption
    for candidate in candidates:
        for page, relative_path in pages:
            interruption = runtime_check()
            if interruption is not None:
                return interruption
            try:
                verified = verifier(page, candidate)
            except Exception:
                verified = False
            if verified:
                matches[relative_path].append(candidate)
    for relative_path in sorted(matches):
        verified = matches[relative_path]
        if len(verified) == 1 and relative_path not in accepted:
            candidate = verified[0]
            accepted[relative_path] = SecretBytes(memoryview(candidate))
            fingerprints[relative_path] = hashlib.sha256(candidate).digest()
        elif len(verified) > 1:
            diagnostics.append(AccessDiagnostic("AMBIGUOUS_CANDIDATE", relative_path))
    return runtime_check()


def merge_process_materials(materials):
    if not materials:
        return AccessMaterial(
            {},
            diagnostics=(AccessDiagnostic("MATERIAL_NOT_FOUND"),),
            outcome=AccessOutcome.MATERIAL_NOT_FOUND,
        )
    accepted = {}
    fingerprints = {}
    diagnostics = []
    for material in materials:
        diagnostics.extend(material.diagnostics)
        for relative_path in tuple(material.by_relative_path):
            secret = material.by_relative_path.pop(relative_path)
            if relative_path in accepted:
                secret.clear()
            else:
                accepted[relative_path] = secret
                fingerprints[relative_path] = material._fingerprint.encode("ascii")
        material.clear()
    if accepted:
        diagnostics = [
            item for item in diagnostics if item.code != "MATERIAL_NOT_FOUND"
        ]
        return AccessMaterial(
            accepted,
            diagnostics=_ordered(diagnostics),
            fingerprint=_fingerprint(fingerprints),
        )
    if any(
        material.outcome is AccessOutcome.MATERIAL_NOT_FOUND for material in materials
    ):
        return AccessMaterial(
            {},
            diagnostics=_ordered(diagnostics),
            outcome=AccessOutcome.MATERIAL_NOT_FOUND,
        )
    first = materials[0]
    return AccessMaterial({}, diagnostics=first.diagnostics, outcome=first.outcome)


def database_relative_paths(db_storage, account_root):
    files, _interruption = _database_files(db_storage, account_root, lambda: None)
    return tuple(relative_path for _path, relative_path in files)


def _database_files(db_storage, account_root, runtime_check):
    try:
        root = Path(account_root).resolve(strict=True)
        storage = Path(db_storage).resolve(strict=True)
        storage.relative_to(root)
    except (OSError, RuntimeError, ValueError):
        return (), None
    results = []
    stack = [storage]
    visited = 0
    while stack and visited < MAX_DATABASE_FILES:
        interruption = runtime_check()
        if interruption is not None:
            return (), interruption
        directory = stack.pop()
        try:
            entries = os.scandir(directory)
        except OSError:
            continue
        with entries:
            for entry in entries:
                interruption = runtime_check()
                if interruption is not None:
                    return (), interruption
                visited += 1
                if visited > MAX_DATABASE_FILES:
                    break
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                        continue
                    if not entry.is_file(
                        follow_symlinks=False
                    ) or not entry.name.casefold().endswith(".db"):
                        continue
                    state = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(state.st_mode):
                        continue
                    resolved = Path(entry.path).resolve(strict=True)
                    relative = resolved.relative_to(root).as_posix()
                except (OSError, RuntimeError, ValueError):
                    continue
                results.append((resolved, relative))
    return tuple(sorted(results, key=lambda item: item[1])), None


def _ordered(diagnostics):
    return tuple(
        sorted(diagnostics, key=lambda item: (item.relative_path or "\uffff", item.code))
    )


def _fingerprint(fingerprints):
    digest = hashlib.sha256()
    for relative_path in sorted(fingerprints):
        digest.update(relative_path.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(fingerprints[relative_path])
    return digest.hexdigest()[:12] if fingerprints else ""
