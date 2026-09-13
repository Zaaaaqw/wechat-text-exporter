"""Discover the supported process and its current account directory."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Protocol, Sequence

from .discovery_sources import (
    CONFIG_SCAN_MAX_BYTES,
    CONFIG_SCAN_MAX_DEPTH,
    CONFIG_SCAN_MAX_ENTRIES,
    CurrentUserConfigSource,
    CurrentUserRegistrySource,
    _account_roots_from_candidate,
    default_account_roots,
    validate_account_root,
)
from .discovery_windows import (
    SUPPORTED_WECHAT_VERSION,
    SUPPORTED_WECHAT_VERSIONS,
    ProcessInfo,
    WindowsProcessSource,
    get_file_version,
    normalize_account_id,
    resolve_current_account_hint,
)


@dataclass(frozen=True)
class DiscoveryResult:
    executable: Path
    version: str
    pid: int
    account_id: str
    account_root: Path
    db_storage: Path


class DiscoveryError(RuntimeError):
    """A stable diagnostic raised when discovery cannot produce a result."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        message = code if not detail else "{}: {}".format(code, detail)
        super().__init__(message)


class ProcessSource(Protocol):
    def running_wechat(self) -> Sequence[ProcessInfo]:
        ...


class ConfigSource(Protocol):
    def candidate_roots(self) -> Sequence[Path]:
        ...


class RegistrySource(Protocol):
    def candidate_roots(self) -> Sequence[Path]:
        ...


def discover_current_account(
    processes: ProcessSource,
    configs: ConfigSource,
    registry: RegistrySource,
    manual_path: Optional[Path] = None,
    *,
    default_roots: Optional[Sequence[Path]] = None,
) -> DiscoveryResult:
    """Find the running supported process and its structurally valid account."""

    running = tuple(
        process
        for process in processes.running_wechat()
        if Path(process.executable).name.casefold() == "weixin.exe"
    )
    if not running:
        raise DiscoveryError("PROCESS_NOT_FOUND")

    supported = tuple(
        sorted(
            (item for item in running if item.version in SUPPORTED_WECHAT_VERSIONS),
            key=lambda item: (
                item.pid,
                os.path.normcase(os.path.abspath(str(item.executable))),
            ),
        )
    )
    if not supported:
        versions = ", ".join(sorted({item.version for item in running}))
        raise DiscoveryError("UNSUPPORTED_VERSION", versions)

    hinted = []
    for item in supported:
        account_id = (
            normalize_account_id(item.account_id)
            if item.account_id is not None
            else None
        )
        if account_id is not None:
            hinted.append((item, account_id))
    if len({account_id.casefold() for _, account_id in hinted}) > 1:
        raise DiscoveryError("AMBIGUOUS_ACCOUNT")
    if hinted:
        process, account_id = hinted[0]
    else:
        process, account_id = supported[0], None

    source_groups = (
        configs.candidate_roots,
        registry.candidate_roots,
        lambda: (
            tuple(default_roots)
            if default_roots is not None
            else default_account_roots()
        ),
    )
    for load_candidates in source_groups:
        account_root = _first_valid_account(load_candidates(), account_id)
        if account_root is not None:
            return _result_for(process, account_root)

    if manual_path is not None:
        account_root = Path(manual_path)
        if validate_account_root(account_root):
            if (
                account_id is not None
                and account_root.name.casefold() != account_id.casefold()
            ):
                raise DiscoveryError("ACCOUNT_MISMATCH")
            return _result_for(process, account_root)

    raise DiscoveryError("ACCOUNT_NOT_FOUND")


def _result_for(process: ProcessInfo, account_root: Path) -> DiscoveryResult:
    root = account_root.resolve()
    return DiscoveryResult(
        executable=Path(process.executable),
        version=process.version,
        pid=process.pid,
        account_id=root.name,
        account_root=root,
        db_storage=root / "db_storage",
    )


def _first_valid_account(
    candidates: Iterable[Path], account_id: Optional[str]
) -> Optional[Path]:
    for candidate in candidates:
        accounts = tuple(_account_roots_from_candidate(Path(candidate)))
        valid = [account for account in accounts if validate_account_root(account)]
        if account_id:
            selected = next(
                (
                    account
                    for account in valid
                    if account.name.casefold() == account_id.casefold()
                ),
                None,
            )
            if selected is not None:
                return selected
            continue
        if valid:
            return valid[0]
    return None
