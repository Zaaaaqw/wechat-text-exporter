"""Version-gated, bounded collection of in-memory database access material."""

from __future__ import annotations

import hashlib
import struct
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
from .discovery import DiscoveryResult
from .privacy import SecretBytes


SUPPORTED_ACCESS_VERSION = "4.1.13.63"
CONFIG_CIPHER_MAGIC = b"Config.Cipher\x00"
PROCESS_TERMINATE = 0x0001
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ALLOWED_PROCESS_ACCESS = PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION
DEFAULT_CHUNK_SIZE = 256 * 1024
DEFAULT_MAX_SCAN_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_ELAPSED_SECONDS = 10.0
DATABASE_HEADER_BYTES = 4096
_RECORD_HEADER = struct.Struct("<HH")
_MAX_PATH_BYTES = 4096
_MAX_CANDIDATE_BYTES = 4096


class UnsupportedVersionError(RuntimeError):
    def __init__(self, version: str) -> None:
        self.code = "UNSUPPORTED_ACCESS_VERSION"
        self.version = version
        super().__init__(self.code)


PageVerifier = Callable[[bytes, bytes], bool]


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
        try:
            process = self._source.open_process(discovery.pid, ALLOWED_PROCESS_ACCESS)
        except OSError:
            return _process_disappeared()

        accepted: Dict[str, SecretBytes] = {}
        fingerprints: Dict[str, bytes] = {}
        diagnostics = []
        seen_paths = set()
        duplicate_paths = set()
        scanner = _CipherRecordScanner()
        scanned_bytes = 0
        started = self._clock()
        try:
            for region in process.readable_regions():
                offset = 0
                while offset < region.size:
                    interruption = self._interruption(
                        process,
                        cancel,
                        started,
                        scanned_bytes,
                    )
                    if interruption is not None:
                        _clear_secrets(accepted)
                        return interruption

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
                    except OSError as error:
                        lost = isinstance(error, ProcessLookupError)
                        if lost or not _is_alive(process):
                            _clear_secrets(accepted)
                            return _process_disappeared()
                        diagnostics.append(AccessDiagnostic("REGION_READ_FAILED"))
                        break
                    if not payload:
                        break
                    if len(payload) > requested:
                        payload = payload[:requested]
                    offset += len(payload)
                    scanned_bytes += len(payload)
                    for raw_path, candidate in scanner.feed(payload):
                        self._consider_candidate(
                            discovery,
                            raw_path,
                            candidate,
                            accepted,
                            fingerprints,
                            diagnostics,
                            seen_paths,
                            duplicate_paths,
                        )
                scanner.region_boundary()
        except ProcessLookupError:
            _clear_secrets(accepted)
            return _process_disappeared()
        else:
            if cancel.is_set():
                _clear_secrets(accepted)
                return _interrupted(AccessOutcome.CANCELLED, "COLLECTION_CANCELLED")
            if not _is_alive(process):
                _clear_secrets(accepted)
                return _process_disappeared()
            if self._clock() - started >= self._max_elapsed_seconds:
                _clear_secrets(accepted)
                return _interrupted(
                    AccessOutcome.SCAN_LIMIT_REACHED,
                    "SCAN_TIME_LIMIT_REACHED",
                )
        finally:
            scanner.clear()
            process.close()

        ordered_diagnostics = _ordered_diagnostics(diagnostics)
        return AccessMaterial(
            accepted,
            diagnostics=ordered_diagnostics,
            fingerprint=_material_fingerprint(fingerprints),
        )

    def _interruption(
        self,
        process: ReadableProcess,
        cancel: Event,
        started: float,
        scanned_bytes: int,
    ) -> Optional[AccessMaterial]:
        if cancel.is_set():
            return _interrupted(AccessOutcome.CANCELLED, "COLLECTION_CANCELLED")
        if not _is_alive(process):
            return _process_disappeared()
        if self._clock() - started >= self._max_elapsed_seconds:
            return _interrupted(
                AccessOutcome.SCAN_LIMIT_REACHED,
                "SCAN_TIME_LIMIT_REACHED",
            )
        if scanned_bytes >= self._max_scan_bytes:
            return _interrupted(
                AccessOutcome.SCAN_LIMIT_REACHED,
                "SCAN_BYTE_LIMIT_REACHED",
            )
        return None

    def _consider_candidate(
        self,
        discovery: DiscoveryResult,
        raw_path: Optional[str],
        candidate: bytearray,
        accepted: Dict[str, SecretBytes],
        fingerprints: Dict[str, bytes],
        diagnostics: list,
        seen_paths: set,
        duplicate_paths: set,
    ) -> None:
        try:
            location = _database_location(raw_path, discovery.account_root)
            if isinstance(location, str):
                diagnostics.append(AccessDiagnostic(location))
                return
            database_path, relative_path = location
            if len(candidate) != 32:
                diagnostics.append(
                    AccessDiagnostic("INVALID_CANDIDATE_LENGTH", relative_path)
                )
                return
            if relative_path in seen_paths:
                if relative_path not in duplicate_paths:
                    diagnostics.append(
                        AccessDiagnostic("DUPLICATE_CANDIDATE", relative_path)
                    )
                    duplicate_paths.add(relative_path)
                prior = accepted.pop(relative_path, None)
                fingerprints.pop(relative_path, None)
                if prior is not None:
                    prior.clear()
                return
            seen_paths.add(relative_path)

            try:
                with database_path.open("rb") as stream:
                    page = stream.read(DATABASE_HEADER_BYTES)
            except OSError:
                diagnostics.append(
                    AccessDiagnostic("DATABASE_NOT_FOUND", relative_path)
                )
                return
            candidate_copy = bytes(candidate)
            try:
                verified = self._verify_page(page, candidate_copy)
            except Exception:
                diagnostics.append(
                    AccessDiagnostic("CANDIDATE_UNMATCHED", relative_path)
                )
                return
            finally:
                del candidate_copy
            if not verified:
                diagnostics.append(
                    AccessDiagnostic("CANDIDATE_UNMATCHED", relative_path)
                )
                return
            accepted[relative_path] = SecretBytes(bytes(candidate))
            fingerprints[relative_path] = hashlib.sha256(candidate).digest()
        finally:
            _zeroize(candidate)


class _CipherRecordScanner:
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
        _zeroize(self._buffer)
        self._buffer.clear()

    def _discard(self, count: int) -> None:
        for index in range(count):
            self._buffer[index] = 0
        del self._buffer[:count]


def _database_location(raw_path: Optional[str], account_root: Path):
    if raw_path is None or not raw_path or "\x00" in raw_path:
        return "INVALID_RECORD_PATH"
    root = Path(account_root).resolve()
    untrusted = Path(raw_path)
    candidate = untrusted if untrusted.is_absolute() else root / untrusted
    try:
        resolved = candidate.resolve()
        relative = resolved.relative_to(root)
    except (OSError, ValueError):
        return "PATH_OUTSIDE_ACCOUNT"
    return resolved, relative.as_posix()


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


def _clear_secrets(secrets: Dict[str, SecretBytes]) -> None:
    for secret in secrets.values():
        secret.clear()
    secrets.clear()


def _is_alive(process: ReadableProcess) -> bool:
    try:
        return process.is_alive()
    except OSError:
        return False


def _zeroize(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _sqlcipher_first_page_verifier(page: bytes, secret: bytes) -> bool:
    """Defer the cipher profile to the version adapter introduced in Task 6."""

    from .sqlcipher import Wechat411363Adapter, verify_first_page

    adapter = Wechat411363Adapter()
    return verify_first_page(page, secret, adapter.parameters)
