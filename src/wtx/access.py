"""Version-gated, bounded collection of in-memory database access material."""

from __future__ import annotations

import hashlib
import time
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
DEFAULT_MAX_ELAPSED_SECONDS = 10.0
DATABASE_HEADER_BYTES = 4096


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
        try:
            process = self._source.open_process(discovery.pid, ALLOWED_PROCESS_ACCESS)
        except Win32ProcessError as error:
            return _win32_failure(error)
        except OSError:
            return _process_disappeared()
        try:
            return self._collect_process(discovery, cancel, process)
        finally:
            process.close()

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
        scanned_bytes = 0
        try:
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
                    scanner.region_boundary()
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
            return AccessMaterial(
                accepted,
                diagnostics=ordered_diagnostics,
                fingerprint=_material_fingerprint(fingerprints),
            )
        finally:
            scanner.clear()
            candidates.clear()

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


def _zeroize(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _sqlcipher_first_page_verifier(page: bytes, secret: bytearray) -> bool:
    """Defer the cipher profile to the version adapter introduced in Task 6."""

    from .sqlcipher import Wechat411363Adapter, verify_first_page

    adapter = Wechat411363Adapter()
    return verify_first_page(page, secret, adapter.parameters)
