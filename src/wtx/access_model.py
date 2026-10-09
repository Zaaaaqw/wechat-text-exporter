"""Public value objects and protocols for access-material collection."""

from dataclasses import dataclass
from enum import Enum
from threading import Event
from typing import Dict, Iterable, Protocol, Tuple

from .discovery import DiscoveryResult
from .privacy import SecretBytes


ACCESS_ADAPTER_VERSION = "wechat-4.1.13.63-v1"
ACCESS_ADAPTER_VERSION_411365 = "wechat-4.1.13.65-v3"
ACCESS_ADAPTER_VERSION_411159 = "wechat-4.1.15.9-v1"
ACCESS_ADAPTER_VERSION_411156 = "wechat-4.1.15.6-v1"


class AccessOutcome(str, Enum):
    READY = "ready"
    CANCELLED = "cancelled"
    PROCESS_ACCESS_DENIED = "process_access_denied"
    PROCESS_DISAPPEARED = "process_disappeared"
    PROCESS_INVALID = "process_invalid"
    PROCESS_QUERY_FAILED = "process_query_failed"
    SCAN_LIMIT_REACHED = "scan_limit_reached"
    MATERIAL_NOT_FOUND = "material_not_found"


@dataclass(frozen=True)
class AccessDiagnostic:
    code: str
    relative_path: str = ""


@dataclass(frozen=True)
class ReadableRegion:
    address: int
    size: int

    def __post_init__(self) -> None:
        if self.address < 0 or self.size < 0:
            raise ValueError("readable region values must be non-negative")


class ReadableProcess(Protocol):
    def readable_regions(self) -> Iterable[ReadableRegion]:
        ...

    def read(self, address: int, size: int) -> bytes:
        ...

    def is_alive(self) -> bool:
        ...

    def close(self) -> None:
        ...


class ReadableRegionSource(Protocol):
    """Injected boundary around platform process-memory APIs."""

    def open_process(self, pid: int, access_mask: int) -> ReadableProcess:
        ...


class AccessMaterial:
    """Memory-only secrets and non-sensitive collection diagnostics."""

    __slots__ = (
        "by_relative_path",
        "adapter_version",
        "diagnostics",
        "outcome",
        "_fingerprint",
    )

    def __init__(
        self,
        by_relative_path: Dict[str, SecretBytes],
        adapter_version: str = ACCESS_ADAPTER_VERSION,
        diagnostics: Tuple[AccessDiagnostic, ...] = (),
        outcome: AccessOutcome = AccessOutcome.READY,
        fingerprint: str = "",
    ) -> None:
        if outcome is AccessOutcome.READY and not by_relative_path:
            outcome = AccessOutcome.MATERIAL_NOT_FOUND
            if not any(item.code == "MATERIAL_NOT_FOUND" for item in diagnostics):
                diagnostics = (AccessDiagnostic("MATERIAL_NOT_FOUND"),) + diagnostics
        self.by_relative_path = dict(sorted(by_relative_path.items()))
        self.adapter_version = adapter_version
        self.diagnostics = tuple(diagnostics)
        self.outcome = outcome
        self._fingerprint = fingerprint[:12]

    @property
    def recoverable(self) -> bool:
        return self.outcome is not AccessOutcome.READY

    def clear(self) -> None:
        for secret in self.by_relative_path.values():
            secret.clear()
        self.by_relative_path.clear()
        self._fingerprint = ""

    def to_json(self) -> str:
        raise TypeError("AccessMaterial is memory-only")

    def __getstate__(self):
        raise TypeError("AccessMaterial is memory-only")

    def __reduce_ex__(self, _protocol):
        raise TypeError("AccessMaterial is memory-only")

    def __repr__(self) -> str:
        fingerprint = self._fingerprint or "none"
        return "AccessMaterial(databases={}, fingerprint={}..., outcome={!r})".format(
            len(self.by_relative_path), fingerprint, self.outcome.value
        )


class AccessMaterialProvider(Protocol):
    def collect(self, discovery: DiscoveryResult, cancel: Event) -> AccessMaterial:
        ...
