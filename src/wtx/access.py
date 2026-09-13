"""Version-gated, bounded collection of in-memory database access material."""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
import time
from pathlib import Path
from threading import Event
from typing import Callable, Dict, Optional, Tuple

from .access_model import (
    ACCESS_ADAPTER_VERSION,
    AccessDiagnostic,
    AccessMaterial,
    AccessMaterialProvider,
    AccessOutcome,
    ReadableProcess,
    ReadableRegion,
    ReadableRegionSource,
)
from .access_errors import Win32ProcessError, classify_win32_error
from .access_records import (
    CONFIG_CIPHER_MAGIC,
    CandidateCollection,
    CipherRecordScanner as _CipherRecordScanner,
)
from .access_wcdb import (
    WCDB_CIPHER_OBJECT_OFFSET,
    WcdbObjectScanner,
    decode_cipher_literals,
    range_is_readable,
    unpack_cipher_value,
)
from .discovery import DiscoveryResult
from .privacy import SecretBytes


SUPPORTED_ACCESS_VERSION = "4.1.13.63"
PROCESS_TERMINATE = 0x0001
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ALLOWED_PROCESS_ACCESS = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
DEFAULT_CHUNK_SIZE = 256 * 1024
DEFAULT_MAX_SCAN_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_ELAPSED_SECONDS = 30.0
DATABASE_HEADER_BYTES = 4096
MAX_DATABASE_FILES = 4096
OBJECT_SCAN_TAIL_BYTES = 32 * 1024 * 1024
MAX_POINTER_READ_BYTES = 4 * 1024 * 1024
MAX_READABLE_REGIONS = 65536


class UnsupportedVersionError(RuntimeError):
    def __init__(self, version: str) -> None:
        self.code = "UNSUPPORTED_ACCESS_VERSION"
        self.version = version
        super().__init__(self.code)


PageVerifier = Callable[[bytes, bytearray], bool]


def provider_for(
    version: str,
    *,
    region_source: Optional[ReadableRegionSource] = None,
    page_verifier: Optional[PageVerifier] = None,
) -> AccessMaterialProvider:
    """Select the one provider whose memory layout is explicitly supported."""
    if version != SUPPORTED_ACCESS_VERSION:
        raise UnsupportedVersionError(version)
    if region_source is None:
        from .access_windows import WindowsReadableRegionSource

        region_source = WindowsReadableRegionSource()
    return Wechat411363AccessProvider(
        region_source,
        page_verifier or _sqlcipher_first_page_verifier,
    )


class Wechat411363AccessProvider:
    version = SUPPORTED_ACCESS_VERSION
    adapter_version = ACCESS_ADAPTER_VERSION

    def __init__(
        self,
        region_source: ReadableRegionSource,
        page_verifier: PageVerifier,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        max_elapsed_seconds: float = DEFAULT_MAX_ELAPSED_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if chunk_size <= 0 or max_scan_bytes <= 0 or max_elapsed_seconds <= 0:
            raise ValueError("scan limits must be positive")
        self._source = region_source
        self._verify_page = page_verifier
        self._chunk_size = min(chunk_size, DEFAULT_CHUNK_SIZE)
        self._max_scan_bytes = min(max_scan_bytes, DEFAULT_MAX_SCAN_BYTES)
        self._max_elapsed_seconds = min(
            max_elapsed_seconds, DEFAULT_MAX_ELAPSED_SECONDS
        )
        self._clock = clock

    def collect(self, discovery: DiscoveryResult, cancel: Event) -> AccessMaterial:
        if discovery.version != self.version:
            raise UnsupportedVersionError(discovery.version)
        if cancel.is_set():
            return _interrupted(AccessOutcome.CANCELLED, "COLLECTION_CANCELLED")
        materials = []
        for pid in self._candidate_pids(discovery):
            if cancel.is_set():
                _clear_materials(materials)
                return _interrupted(AccessOutcome.CANCELLED, "COLLECTION_CANCELLED")
            try:
                process = self._source.open_process(pid, ALLOWED_PROCESS_ACCESS)
            except Win32ProcessError as error:
                materials.append(_win32_failure(error))
                continue
            except OSError:
                materials.append(_process_disappeared())
                continue
            try:
                material = self._collect_process(discovery, cancel, process)
            finally:
                process.close()
            if material.outcome is AccessOutcome.CANCELLED:
                _clear_materials(materials)
                return material
            materials.append(material)
        return _merge_process_materials(materials)

    def _candidate_pids(self, discovery: DiscoveryResult) -> Tuple[int, ...]:
        load = getattr(self._source, "candidate_pids", None)
        if load is None:
            return (discovery.pid,)
        try:
            proposed = tuple(int(pid) for pid in load(discovery))
        except (OSError, TypeError, ValueError):
            return (discovery.pid,)
        ordered = []
        for pid in proposed:
            if pid > 0 and pid not in ordered:
                ordered.append(pid)
        if discovery.pid > 0 and discovery.pid not in ordered:
            ordered.insert(0, discovery.pid)
        return tuple(ordered) or (discovery.pid,)

    def _collect_process(
        self,
        discovery: DiscoveryResult,
        cancel: Event,
        process: ReadableProcess,
    ) -> AccessMaterial:
        accepted: Dict[str, SecretBytes] = {}
        fingerprints: Dict[str, bytes] = {}
        diagnostics = []
        candidates = CandidateCollection(discovery.account_root, _zeroize)
        scanner = _CipherRecordScanner()
        object_scanner = WcdbObjectScanner()
        scanned_regions = []
        scanned_bytes = 0
        object_found_at = None
        stop_scan = False
        try:
            started = self._clock()
            try:
                for region in process.readable_regions():
                    if len(scanned_regions) >= MAX_READABLE_REGIONS:
                        _clear_secrets(accepted)
                        return _interrupted(
                            AccessOutcome.SCAN_LIMIT_REACHED,
                            "REGION_LIMIT_REACHED",
                        )
                    scanned_regions.append(region)
                for region in tuple(scanned_regions):
                    offset = 0
                    while offset < region.size:
                        interruption = self._runtime_interruption(
                            process, cancel, started
                        )
                        if interruption is not None:
                            _clear_secrets(accepted)
                            return interruption
                        if scanned_bytes >= self._max_scan_bytes:
                            if object_scanner.config_pointers():
                                stop_scan = True
                                break
                            _clear_secrets(accepted)
                            return _interrupted(
                                AccessOutcome.SCAN_LIMIT_REACHED,
                                "SCAN_BYTE_LIMIT_REACHED",
                            )
                        requested = min(
                            self._chunk_size,
                            region.size - offset,
                            self._max_scan_bytes - scanned_bytes,
                        )
                        if requested <= 0:
                            _clear_secrets(accepted)
                            return _interrupted(
                                AccessOutcome.SCAN_LIMIT_REACHED,
                                "SCAN_BYTE_LIMIT_REACHED",
                            )
                        try:
                            payload = process.read(region.address + offset, requested)
                        except Win32ProcessError as error:
                            _clear_secrets(accepted)
                            return _win32_failure(error)
                        except ProcessLookupError:
                            _clear_secrets(accepted)
                            return _process_disappeared()
                        except OSError:
                            interruption = self._runtime_interruption(
                                process, cancel, started
                            )
                            if interruption is not None:
                                _clear_secrets(accepted)
                                return interruption
                            diagnostics.append(AccessDiagnostic("REGION_READ_FAILED"))
                            break
                        if not payload:
                            break
                        if len(payload) > requested:
                            payload = payload[:requested]
                        offset += len(payload)
                        scanned_bytes += len(payload)
                        object_scanner.feed(
                            region.address + offset - len(payload), payload
                        )
                        if object_scanner.config_pointers():
                            if object_found_at is None:
                                object_found_at = scanned_bytes
                            elif scanned_bytes - object_found_at >= OBJECT_SCAN_TAIL_BYTES:
                                stop_scan = True
                        batch = list(scanner.feed(payload))
                        try:
                            for index, (raw_path, candidate) in enumerate(batch):
                                interruption = self._runtime_interruption(
                                    process, cancel, started
                                )
                                if interruption is not None:
                                    _clear_secrets(accepted)
                                    return interruption
                                candidates.add(raw_path, candidate)
                                batch[index] = (raw_path, None)
                        finally:
                            for _raw_path, pending in batch:
                                if pending is not None:
                                    _zeroize(pending)
                        if stop_scan:
                            break
                    scanner.region_boundary()
                    object_scanner.region_boundary()
                    if stop_scan:
                        break
            except Win32ProcessError as error:
                _clear_secrets(accepted)
                return _win32_failure(error)
            except ProcessLookupError:
                _clear_secrets(accepted)
                return _process_disappeared()
            except OSError:
                _clear_secrets(accepted)
                return _interrupted(
                    AccessOutcome.PROCESS_QUERY_FAILED,
                    "PROCESS_QUERY_FAILED",
                )
            else:
                interruption = self._runtime_interruption(process, cancel, started)
                if interruption is not None:
                    _clear_secrets(accepted)
                    return interruption
                diagnostics.extend(candidates.diagnostics())
                object_candidates, pointer_bytes, interruption = (
                    self._read_object_candidates(
                        process,
                        tuple(scanned_regions),
                        object_scanner.config_pointers(),
                        cancel,
                        started,
                        MAX_POINTER_READ_BYTES,
                    )
                )
                scanned_bytes += pointer_bytes
                if interruption is not None:
                    for candidate in object_candidates:
                        _zeroize(candidate)
                    _clear_secrets(accepted)
                    return interruption
                try:
                    interruption = self._verify_object_candidates(
                        discovery,
                        object_candidates,
                        process,
                        cancel,
                        started,
                        accepted,
                        fingerprints,
                        diagnostics,
                    )
                finally:
                    for candidate in object_candidates:
                        _zeroize(candidate)
                if interruption is not None:
                    _clear_secrets(accepted)
                    return interruption
                interruption = self._verify_candidates(
                    candidates,
                    process,
                    cancel,
                    started,
                    accepted,
                    fingerprints,
                    diagnostics,
                )
                if interruption is not None:
                    _clear_secrets(accepted)
                    return interruption

            ordered_diagnostics = _ordered_diagnostics(diagnostics)
            if not accepted:
                return AccessMaterial(
                    {},
                    diagnostics=(AccessDiagnostic("MATERIAL_NOT_FOUND"),)
                    + ordered_diagnostics,
                    outcome=AccessOutcome.MATERIAL_NOT_FOUND,
                )
            return AccessMaterial(
                accepted,
                diagnostics=ordered_diagnostics,
                fingerprint=_material_fingerprint(fingerprints),
            )
        finally:
            scanner.clear()
            object_scanner.clear()
            candidates.clear()

    def _read_object_candidates(
        self,
        process: ReadableProcess,
        regions: Tuple[ReadableRegion, ...],
        config_pointers: Tuple[int, ...],
        cancel: Event,
        started: float,
        remaining_bytes: int,
    ):
        candidates = []
        consumed = 0

        def read_exact(address: int, size: int):
            nonlocal consumed
            if not range_is_readable(address, size, regions):
                return None
            if size > remaining_bytes - consumed:
                return None
            payload = process.read(address, size)
            payload = payload[:size]
            consumed += len(payload)
            return payload if len(payload) == size else None

        try:
            for config_pointer in config_pointers:
                interruption = self._runtime_interruption(process, cancel, started)
                if interruption is not None:
                    return candidates, consumed, interruption
                object_address = config_pointer + WCDB_CIPHER_OBJECT_OFFSET
                descriptor = read_exact(object_address, 16)
                if descriptor is None:
                    continue
                value = unpack_cipher_value(descriptor)
                if value is None:
                    continue
                data_pointer, data_size = value
                encoded_payload = read_exact(data_pointer, data_size)
                if encoded_payload is None:
                    continue
                encoded = bytearray(encoded_payload)
                decoded = ()
                try:
                    decoded = decode_cipher_literals(encoded)
                    for candidate in decoded:
                        if len(candidate) != 32 or any(
                            hmac.compare_digest(candidate, existing)
                            for existing in candidates
                        ):
                            _zeroize(candidate)
                        else:
                            candidates.append(candidate)
                finally:
                    _zeroize(encoded)
        except Win32ProcessError as error:
            return candidates, consumed, _win32_failure(error)
        except ProcessLookupError:
            return candidates, consumed, _process_disappeared()
        except OSError:
            return candidates, consumed, _interrupted(
                AccessOutcome.PROCESS_QUERY_FAILED, "PROCESS_QUERY_FAILED"
            )
        return candidates, consumed, None

    def _verify_object_candidates(
        self,
        discovery: DiscoveryResult,
        candidates,
        process: ReadableProcess,
        cancel: Event,
        started: float,
        accepted: Dict[str, SecretBytes],
        fingerprints: Dict[str, bytes],
        diagnostics: list,
    ) -> Optional[AccessMaterial]:
        databases = _database_files(discovery.db_storage, discovery.account_root)
        matches = {relative_path: [] for _path, relative_path in databases}
        pages = []
        for database, relative_path in databases:
            try:
                with database.open("rb") as stream:
                    page = stream.read(DATABASE_HEADER_BYTES)
            except OSError:
                continue
            pages.append((page, relative_path))
        for candidate in candidates:
            for page, relative_path in pages:
                interruption = self._runtime_interruption(process, cancel, started)
                if interruption is not None:
                    return interruption
                try:
                    verified = self._verify_page(page, candidate)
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
                diagnostics.append(
                    AccessDiagnostic("AMBIGUOUS_CANDIDATE", relative_path)
                )
        return self._runtime_interruption(process, cancel, started)

    def _interruption(
        self,
        process: ReadableProcess,
        cancel: Event,
        started: float,
        scanned_bytes: int,
    ) -> Optional[AccessMaterial]:
        interruption = self._runtime_interruption(process, cancel, started)
        if interruption is not None:
            return interruption
        if scanned_bytes >= self._max_scan_bytes:
            return _interrupted(
                AccessOutcome.SCAN_LIMIT_REACHED,
                "SCAN_BYTE_LIMIT_REACHED",
            )
        return None

    def _runtime_interruption(
        self,
        process: ReadableProcess,
        cancel: Event,
        started: float,
    ) -> Optional[AccessMaterial]:
        if cancel.is_set():
            return _interrupted(AccessOutcome.CANCELLED, "COLLECTION_CANCELLED")
        try:
            alive = process.is_alive()
        except Win32ProcessError as error:
            return _win32_failure(error)
        except OSError:
            return _process_disappeared()
        if not alive:
            return _process_disappeared()
        if self._clock() - started >= self._max_elapsed_seconds:
            return _interrupted(
                AccessOutcome.SCAN_LIMIT_REACHED,
                "SCAN_TIME_LIMIT_REACHED",
            )
        return None

    def _verify_candidates(
        self,
        candidates: CandidateCollection,
        process: ReadableProcess,
        cancel: Event,
        started: float,
        accepted: Dict[str, SecretBytes],
        fingerprints: Dict[str, bytes],
        diagnostics: list,
    ) -> Optional[AccessMaterial]:
        for group in candidates.groups():
            pending = list(group.candidates)
            group.candidates.clear()
            try:
                interruption = self._runtime_interruption(process, cancel, started)
                if interruption is not None:
                    return interruption
                if not pending:
                    continue
                try:
                    with group.database_path.open("rb") as stream:
                        page = stream.read(DATABASE_HEADER_BYTES)
                except OSError:
                    diagnostics.append(
                        AccessDiagnostic("DATABASE_NOT_FOUND", group.relative_path)
                    )
                    continue
                interruption = self._runtime_interruption(process, cancel, started)
                if interruption is not None:
                    return interruption
                verified_candidates = []
                for index, candidate in enumerate(pending):
                    interruption = self._runtime_interruption(
                        process, cancel, started
                    )
                    if interruption is not None:
                        return interruption
                    try:
                        verified = self._verify_page(page, candidate)
                    except Exception:
                        verified = False
                    interruption = self._runtime_interruption(
                        process, cancel, started
                    )
                    if interruption is not None:
                        return interruption
                    if verified:
                        verified_candidates.append(candidate)
                    else:
                        _zeroize(candidate)
                        pending[index] = None
                        diagnostics.append(
                            AccessDiagnostic(
                                "CANDIDATE_UNMATCHED",
                                group.relative_path,
                            )
                        )
                if len(verified_candidates) == 1:
                    candidate = verified_candidates[0]
                    accepted[group.relative_path] = SecretBytes(memoryview(candidate))
                    fingerprints[group.relative_path] = hashlib.sha256(
                        candidate
                    ).digest()
            finally:
                for candidate in pending:
                    if candidate is not None:
                        _zeroize(candidate)
        return self._runtime_interruption(process, cancel, started)


def _material_fingerprint(fingerprints: Dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for relative_path in sorted(fingerprints):
        digest.update(relative_path.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(fingerprints[relative_path])
    return digest.hexdigest()[:12] if fingerprints else ""


def _ordered_diagnostics(diagnostics) -> Tuple[AccessDiagnostic, ...]:
    return tuple(
        sorted(
            diagnostics,
            key=lambda item: (item.relative_path or "\uffff", item.code),
        )
    )


def _interrupted(outcome: AccessOutcome, code: str) -> AccessMaterial:
    return AccessMaterial(
        {},
        diagnostics=(AccessDiagnostic(code),),
        outcome=outcome,
    )


def _process_disappeared() -> AccessMaterial:
    return _interrupted(AccessOutcome.PROCESS_DISAPPEARED, "PROCESS_DISAPPEARED")


def _win32_failure(error: Win32ProcessError) -> AccessMaterial:
    outcome, code = classify_win32_error(error)
    return _interrupted(outcome, code)


def _clear_secrets(secrets: Dict[str, SecretBytes]) -> None:
    for secret in secrets.values():
        secret.clear()
    secrets.clear()


def _clear_materials(materials) -> None:
    for material in materials:
        material.clear()


def _merge_process_materials(materials) -> AccessMaterial:
    if not materials:
        return _interrupted(AccessOutcome.MATERIAL_NOT_FOUND, "MATERIAL_NOT_FOUND")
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
            diagnostics=_ordered_diagnostics(diagnostics),
            fingerprint=_material_fingerprint(fingerprints),
        )
    not_found = any(
        material.outcome is AccessOutcome.MATERIAL_NOT_FOUND for material in materials
    )
    if not_found:
        return AccessMaterial(
            {},
            diagnostics=_ordered_diagnostics(diagnostics),
            outcome=AccessOutcome.MATERIAL_NOT_FOUND,
        )
    first = materials[0]
    return AccessMaterial({}, diagnostics=first.diagnostics, outcome=first.outcome)


def _database_files(db_storage: Path, account_root: Path):
    try:
        root = Path(account_root).resolve(strict=True)
        storage = Path(db_storage).resolve(strict=True)
        storage.relative_to(root)
    except (OSError, RuntimeError, ValueError):
        return ()
    results = []
    stack = [storage]
    visited = 0
    while stack and visited < MAX_DATABASE_FILES:
        directory = stack.pop()
        try:
            entries = sorted(
                os.scandir(directory), key=lambda item: item.name.casefold()
            )
        except OSError:
            continue
        for entry in entries:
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
    return tuple(sorted(results, key=lambda item: item[1]))


def _zeroize(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _sqlcipher_first_page_verifier(page: bytes, secret: bytearray) -> bool:
    """Defer the cipher profile to the version adapter introduced in Task 6."""

    from .sqlcipher import Wechat411363Adapter, verify_first_page

    adapter = Wechat411363Adapter()
    return verify_first_page(page, secret, adapter.parameters)
