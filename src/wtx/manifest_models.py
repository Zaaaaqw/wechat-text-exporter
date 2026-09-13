"""Immutable public value types for manifest creation and Task 13 orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path

from .messages import ShardDiagnostic


class ManifestError(RuntimeError):
    """A manifest cannot be produced without weakening its guarantees."""


@dataclass(frozen=True)
class ExportResult:
    csv_path: Path
    json_path: Path
    html_path: Path

    def __post_init__(self) -> None:
        for field in ("csv_path", "json_path", "html_path"):
            object.__setattr__(self, field, Path(getattr(self, field)))

    @property
    def paths(self) -> tuple[Path, Path, Path]:
        return self.csv_path, self.json_path, self.html_path

    @property
    def root(self) -> Path:
        parents = {Path(os.path.abspath(path)).parent for path in self.paths}
        if len(parents) != 1:
            raise ValueError("exports must share one directory")
        return next(iter(parents))


@dataclass(frozen=True)
class ExportSummary:
    application_version: str
    adapter_version: str
    single_conversation_count: int
    group_conversation_count: int
    total_message_count: int
    earliest: datetime | None
    latest: datetime | None
    diagnostics: tuple[ShardDiagnostic, ...] = ()
    successful_shards: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "successful_shards", tuple(self.successful_shards))
        if not self.application_version or not self.adapter_version:
            raise ValueError("versions must be nonempty")
        counts = (
            self.single_conversation_count,
            self.group_conversation_count,
            self.total_message_count,
        )
        if any(type(value) is not int or value < 0 for value in counts):
            raise ValueError("summary counts must be nonnegative integers")
        if counts[0] + counts[1] > counts[2]:
            raise ValueError("conversation count exceeds message count")
        if (self.earliest is None) != (self.latest is None):
            raise ValueError("time range must be complete")
        if (self.total_message_count == 0) != (self.earliest is None):
            raise ValueError("time range does not match message count")
        for value in (self.earliest, self.latest):
            if value is not None and (
                value.tzinfo is None or value.utcoffset() is None
            ):
                raise ValueError("summary times must be timezone-aware")
        if self.earliest is not None and self.earliest > self.latest:
            raise ValueError("time range is reversed")
        if (any(not isinstance(name, str) or not name or Path(name).is_absolute()
                       or Path(name).drive or "\\" in name or ".." in name.split("/")
                       or not name.casefold().endswith(".db")
                       for name in self.successful_shards)
                or len(set(self.successful_shards)) != len(self.successful_shards)):
            raise ValueError("successful_shards must be unique relative database names")


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    mismatched_files: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()

    @property
    def valid(self) -> bool:
        return self.ok

    @property
    def verified(self) -> bool:
        return self.ok
