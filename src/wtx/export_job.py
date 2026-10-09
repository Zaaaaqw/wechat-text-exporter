"""Run one account's snapshot-to-delivery export as a recoverable job.

No production 4.1.13.63 cipher/schema profile is enabled before real-machine
validation. Synthetic fixture injection is deliberately explicit.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from threading import Event
from typing import Callable, Mapping, Sequence
from uuid import uuid4

from .access import provider_for
from .access_model import AccessMaterialProvider, AccessOutcome
from .contacts import ContactDirectory, load_contact_directory
from .discovery import DiscoveryError, DiscoveryResult, discover_current_account
from .discovery_sources import CurrentUserConfigSource, CurrentUserRegistrySource
from .discovery_windows import WindowsProcessSource
from .export_common import ExportError
from .export_csv import export_csv
from .export_html import export_html
from .export_json import export_json
from .manifest import build_manifest, verify_delivery, write_manifest_atomic
from .manifest_models import ExportResult, ExportSummary, ManifestError
from .messages import ShardDiagnostic, iter_text_messages
from .pipeline import (
    InputIdentity, MessagePipeline, NormalizedIndex, PipelineCancelled,
    PipelineError, PipelinePhase, _atomic_json,
)
from .schema import (
    DatabaseRole, MissingSchemaError, SchemaError, Wechat411363Adapter,
    Wechat411365Adapter, Wechat411156Adapter, Wechat411159Adapter,
)
from .snapshot import SnapshotError, SnapshotResult, SnapshotService
from .sqlcipher import (
    CipherParameters, DecodeError, Wechat411363Adapter as CipherAdapter,
    Wechat411365Adapter as Cipher411365Adapter,
    Wechat411156Adapter as Cipher411156Adapter,
    Wechat411159Adapter as Cipher411159Adapter, decode_database,
)


@dataclass(frozen=True)
class ExportRequest:
    working_root: Path
    snapshot_root: Path
    export_root: Path
    manual_account_root: Path | None = None
    wait_for_exit: Callable[[Event], None] | None = None
    expected_account_id: str | None = field(default=None, repr=False)
    expected_account_root: Path | None = field(default=None, repr=False)


class ProgressStatus(str, Enum):
    COMPLETE = "complete"
    STAGED = "staged"
    VERIFIED = "verified"


@dataclass(frozen=True)
class ProgressEvent:
    phase: PipelinePhase
    status: ProgressStatus = ProgressStatus.COMPLETE
    resumed: bool = False
    message_count: int = 0
    completed_shards: int = 0


class ExportJobError(RuntimeError):
    """A fixed public code; never forwards a source path or secret-bearing cause."""

    def __init__(
        self, code: str, diagnostics: Sequence[ShardDiagnostic] = (),
        cleanup_failures: Sequence[str] = (),
    ) -> None:
        self.code = code
        self.diagnostics = tuple(diagnostics)
        self.cleanup_failures = tuple(cleanup_failures)
        super().__init__(code)


def _default_discover(request: ExportRequest) -> DiscoveryResult:
    return discover_current_account(
        WindowsProcessSource(), CurrentUserConfigSource(),
        CurrentUserRegistrySource(), manual_path=request.manual_account_root,
    )


def _safe_relative_database(value: str) -> Path:
    path = Path(value)
    if (
        not value or path.is_absolute() or ".." in path.parts
        or not path.name.casefold().endswith(".db")
    ):
        raise ExportJobError("DATABASE_ROLE_INVALID")
    return path


DatabaseRoleResolver = Callable[
    [SnapshotResult], Mapping[DatabaseRole, Sequence[str]]
]


def classify_411365_snapshot_roles(
    snapshot: SnapshotResult,
) -> Mapping[DatabaseRole, Sequence[str]]:
    """Classify the version's sharded databases by their snapshot directory.

    The contact shards contain both the contact and group-member tables. Other
    database families are deliberately left out of decoding but remain covered
    by the snapshot manifest.
    """

    databases = sorted(
        (
            Path(name).as_posix()
            for name in snapshot.source_hashes
            if name.casefold().endswith(".db")
        ),
        key=str.casefold,
    )
    contacts = tuple(
        name for name in databases
        if (
            len(Path(name).parts) == 2
            and Path(name).parts[0].casefold() == "contact"
            and "fts" not in Path(name).stem.casefold()
        )
    )
    messages = tuple(
        name for name in databases
        if (
            len(Path(name).parts) == 2
            and Path(name).parts[0].casefold() == "message"
            and re.fullmatch(
                r"(?:biz_)?message_\d+\.db", Path(name).name,
                flags=re.IGNORECASE,
            )
        )
    )
    return {
        DatabaseRole.CONTACTS: contacts,
        DatabaseRole.GROUP_MEMBERS: contacts,
        DatabaseRole.MESSAGES: messages,
    }


def _paths_overlap(first: Path, second: Path) -> bool:
    left, right = os.path.normcase(str(first)), os.path.normcase(str(second))
    try:
        common = os.path.commonpath((left, right))
    except ValueError:  # Different Windows drives cannot overlap.
        return False
    return common in (left, right)


class ExportJob:
    """Coordinate independently tested components without retaining chat rows."""

    def __init__(
        self,
        *,
        discover: Callable[[ExportRequest], DiscoveryResult] | None = None,
        access_provider: AccessMaterialProvider | None = None,
        snapshot_service: SnapshotService | None = None,
        schema_adapter: Wechat411363Adapter | None = None,
        cipher_parameters: CipherParameters | None = None,
        database_roles: Mapping[DatabaseRole, Sequence[str]] | None = None,
        database_role_resolver: DatabaseRoleResolver | None = None,
        decoder: Callable[[Path, Path, bytes, CipherParameters, Event], None] = decode_database,
        synthetic_fixture: bool = False,
        validation_report: Path | None = None,
        sealed_snapshot: SnapshotResult | None = None,
        application_version: str | None = None,
    ) -> None:
        self._discover = discover or _default_discover
        self._access_provider = access_provider
        self._snapshot_service = snapshot_service or SnapshotService()
        self._schema_adapter = schema_adapter
        self._cipher_parameters = cipher_parameters or CipherAdapter.parameters
        if database_roles is not None and database_role_resolver is not None:
            raise ValueError("database roles and resolver are mutually exclusive")
        self._database_roles = self._normalize_database_roles(database_roles or {})
        self._database_role_resolver = database_role_resolver
        self._decoder = decoder
        self.synthetic_fixture = synthetic_fixture
        self._validation_report = validation_report
        self._sealed_snapshot = sealed_snapshot
        self._application_version = application_version
        self.last_delivery: Path | None = None
        self.last_snapshot: Path | None = None
        self.last_diagnostics: tuple[ShardDiagnostic, ...] = ()
        self.last_cleanup_failures: tuple[str, ...] = ()

    @classmethod
    def for_wechat_411365(cls, **kwargs) -> "ExportJob":
        """Build the machine-validated .65 production wiring."""

        return cls(
            schema_adapter=Wechat411365Adapter.validated_profile(),
            cipher_parameters=Cipher411365Adapter.parameters,
            database_role_resolver=classify_411365_snapshot_roles,
            **kwargs,
        )

    @classmethod
    def for_wechat_411159(cls, **kwargs) -> "ExportJob":
        """Candidate wiring; production remains gated until independent PASS."""
        return cls(
            schema_adapter=Wechat411159Adapter.candidate_profile(),
            cipher_parameters=Cipher411159Adapter.parameters,
            database_role_resolver=classify_411365_snapshot_roles,
            **kwargs,
        )

    @classmethod
    def for_wechat_411156(cls, **kwargs) -> "ExportJob":
        """Candidate .15.6 wiring; independent production evidence pending."""
        return cls(
            schema_adapter=Wechat411156Adapter.candidate_profile(),
            cipher_parameters=Cipher411156Adapter.parameters,
            database_role_resolver=classify_411365_snapshot_roles,
            **kwargs,
        )

    def run(
        self,
        request: ExportRequest,
        progress: Callable[[ProgressEvent], None],
        cancel: Event,
    ) -> ExportSummary:
        """Return a summary only after staged and published delivery both verify."""

        material = None
        stage: Path | None = None
        published: Path | None = None
        succeeded = False
        pipeline: MessagePipeline | None = None
        self.last_diagnostics = ()
        self.last_cleanup_failures = ()
        self.last_snapshot = None
        try:
            self._require_profile()
            self._check_cancel(cancel)
            discovery = self._discover(request)
            expected_version = self._application_version or self._schema_adapter.version
            if discovery.version != expected_version or not discovery.account_id:
                raise ExportJobError("UNSUPPORTED_VERSION")
            account_root = discovery.account_root.resolve()
            try:
                expected_root = (None if request.expected_account_root is None else
                                 Path(request.expected_account_root).resolve(strict=True))
            except (OSError, ValueError):
                raise ExportJobError("ACCOUNT_CHANGED") from None
            if ((request.expected_account_id is not None
                 and discovery.account_id != request.expected_account_id)
                    or (expected_root is not None and
                        os.path.normcase(str(expected_root)) != os.path.normcase(str(account_root)))):
                raise ExportJobError("ACCOUNT_CHANGED")
            if (
                account_root.name.casefold() != discovery.account_id.casefold()
                or discovery.db_storage.resolve() != account_root / "db_storage"
            ):
                raise ExportJobError("ACCOUNT_MISMATCH")
            self._validate_destinations(request, account_root)
            self._emit(progress, PipelinePhase.DISCOVERED)
            self._check_cancel(cancel)

            provider = self._access_provider or provider_for(discovery.version)
            material = provider.collect(discovery, cancel)
            if material.outcome is not AccessOutcome.READY:
                raise ExportJobError(
                    "CANCELLED" if material.outcome is AccessOutcome.CANCELLED
                    else "ACCESS_NOT_READY"
                )
            self._emit(progress, PipelinePhase.ACCESS_READY)
            self._check_cancel(cancel)

            if request.wait_for_exit is not None:
                request.wait_for_exit(cancel)
            self._validate_destinations(request, account_root)
            if self._sealed_snapshot is None:
                snapshot_destination = self._snapshot_destination(request.snapshot_root, discovery.db_storage, cancel)
                self._validate_destinations(replace(request, snapshot_root=snapshot_destination), account_root)
                snapshot = self._snapshot_service.create(discovery, snapshot_destination, cancel)
            else:
                snapshot = self._sealed_snapshot
                if not SnapshotService.verify_snapshot_files(snapshot):
                    raise ExportJobError("SNAPSHOT_INVALID")
            dynamic_roles = self._database_role_resolver is not None
            if dynamic_roles:
                self._database_roles = self._resolve_database_roles(snapshot)
            self._check_snapshot_mapping(snapshot, require_all=not dynamic_roles)
            self.last_snapshot = snapshot.root
            self._emit(progress, PipelinePhase.SNAPSHOT_READY)
            self._check_cancel(cancel)

            identity = InputIdentity(
                discovery.version,
                material.adapter_version,
                tuple(sorted(snapshot.source_hashes.items())),
            )
            self._validate_destinations(request, account_root)
            pipeline = MessagePipeline(
                Path(request.working_root) / "index" / identity.digest(), identity
            )
            prior = pipeline.phase
            pipeline.initialize()
            self._advance(pipeline, PipelinePhase.ACCESS_READY)
            self._advance(pipeline, PipelinePhase.SNAPSHOT_READY)
            decoded = self._decoded_paths(snapshot)
            if self._rank(pipeline.phase) < self._rank(PipelinePhase.PARSED):
                failed_shards = self._decode(snapshot, material, decoded, cancel)
                decoded_identity = self._decoded_state(
                    {name: path for name, path in decoded.items() if name not in failed_shards}, cancel
                )
                self._advance(pipeline, PipelinePhase.DECODED)
            else:
                failed_shards = set()
                decoded_identity = None
            # The access material is not needed by parsing or publication.
            material.clear()
            self._emit(progress, PipelinePhase.DECODED, resumed=prior is not None and self._rank(prior) >= self._rank(PipelinePhase.PARSED))
            self._verify_decoded(decoded, failed_shards, decoded_identity, cancel)
            self._check_cancel(cancel)

            adapter = self._schema_adapter
            assert adapter is not None  # _require_profile checks this.
            if self._rank(pipeline.phase) >= self._rank(PipelinePhase.PARSED):
                self.last_diagnostics, successful_shards = self._load_diagnostics(pipeline, identity)
                index = pipeline.normalize((), cancel_requested=cancel.is_set)
            else:
                contacts = self._contacts(decoded, adapter)
                message_paths = (
                    decoded[name]
                    for name in self._database_roles[DatabaseRole.MESSAGES]
                    if name not in failed_shards
                )
                parsed = iter_text_messages(message_paths, contacts, adapter)

                def checked_messages():
                    yield from parsed.messages
                    self.last_diagnostics = (*self.last_diagnostics, *parsed.diagnostics)
                    if not parsed.successful_shards:
                        raise ExportJobError("ALL_SHARDS_FAILED", self.last_diagnostics)
                    self._save_diagnostics(pipeline, identity, self.last_diagnostics,
                                           parsed.successful_shards)

                index = pipeline.normalize(
                    checked_messages(), cancel_requested=cancel.is_set
                )
                successful_shards = tuple(sorted(parsed.successful_shards))
            self._verify_decoded(decoded, failed_shards, decoded_identity, cancel)
            with index:
                self._verify_index(pipeline)
                self._emit(progress, PipelinePhase.PARSED, resumed=prior is not None and self._rank(prior) >= self._rank(PipelinePhase.PARSED), message_count=index.count, completed_shards=len(successful_shards))
                self._verify_index(pipeline)
                self._verify_decoded(decoded, failed_shards, decoded_identity, cancel)
                self._check_cancel(cancel)
                summary = self._summary(index, discovery.version, identity.adapter_version,
                                        self.last_diagnostics, successful_shards)
                self._validate_destinations(request, account_root)
                root = Path(os.path.abspath(request.export_root))
                root.mkdir(parents=True, exist_ok=True)
                stage = root / (".staging-" + uuid4().hex)
                stage.mkdir()
                metadata = {
                    "application_version": discovery.version,
                    "adapter_version": identity.adapter_version,
                    "diagnostics": [
                        {"relative_path": item.relative_path, "code": item.code, "detail": item.detail}
                        for item in self.last_diagnostics
                    ],
                }
                exports = ExportResult(
                    export_csv(index, stage, cancel_requested=cancel.is_set),
                    export_json(index, stage, metadata, cancel_requested=cancel.is_set),
                    export_html(index, stage, metadata, cancel_requested=cancel.is_set),
                )
                self._verify_index(pipeline)
                self._advance(pipeline, PipelinePhase.EXPORTED)
                self._emit(progress, PipelinePhase.EXPORTED, message_count=index.count,
                           completed_shards=len(successful_shards))
                self._verify_index(pipeline)
                self._verify_decoded(decoded, failed_shards, decoded_identity, cancel)
                self._check_cancel(cancel)
                document = build_manifest(snapshot, exports, summary)
                manifest = write_manifest_atomic(document, stage / "manifest.json")
                self._verify(manifest, snapshot, discovery, cancel)
                self._verify_index(pipeline)
                final = root / ("run-" + stage.name.removeprefix(".staging-"))
                os.replace(stage, final)
                stage = None
                published = final
                self._verify(final / "manifest.json", snapshot, discovery, cancel)
                self._verify_index(pipeline)
                self._advance(pipeline, PipelinePhase.VERIFIED)
                self.last_delivery = final
                self.last_snapshot = snapshot.root
                self._emit(progress, PipelinePhase.VERIFIED, message_count=index.count,
                           completed_shards=len(successful_shards))
                succeeded = True
                return summary
        except ExportJobError:
            raise
        except (DiscoveryError, SnapshotError, DecodeError) as error:
            raise ExportJobError(error.code) from None
        except PipelineCancelled:
            raise ExportJobError("CANCELLED") from None
        except ManifestError:
            raise ExportJobError("MANIFEST_FAILED") from None
        except ExportError:
            raise ExportJobError("EXPORT_FAILED") from None
        except PipelineError:
            raise ExportJobError("PIPELINE_FAILED") from None
        except (OSError, ValueError):
            raise ExportJobError("JOB_FAILED") from None
        except Exception:
            raise ExportJobError("JOB_FAILED") from None
        finally:
            if material is not None:
                material.clear()
            failures: list[str] = []
            if stage is not None:
                failures.extend(self._discard_stage(stage))
            if published is not None and not succeeded:
                quarantine = published.with_name(".failed-" + published.name.removeprefix("run-"))
                try:
                    os.replace(published, quarantine)
                    failures.extend(self._discard_stage(quarantine))
                except OSError:
                    failures.append(published.name)
            if failures:
                self.last_cleanup_failures = tuple(failures)
                active_error = sys.exc_info()[1]
                if isinstance(active_error, ExportJobError):
                    active_error.cleanup_failures = self.last_cleanup_failures

    def _require_profile(self) -> None:
        adapter = self._schema_adapter
        is_411365 = isinstance(adapter, (
            Wechat411365Adapter, Wechat411156Adapter, Wechat411159Adapter,
        ))
        if (
            adapter is None or (adapter.message is None and not is_411365)
            or (not self._database_roles and self._database_role_resolver is None)
        ):
            raise ExportJobError("PROFILE_UNVALIDATED")
        if not self.synthetic_fixture:
            source_report = (
                Path(__file__).resolve().parents[2]
                / "docs" / "validation" / (adapter.version + "-acceptance.md")
            )
            bundled_report = (
                Path(__file__).resolve().parent
                / "resources" / (adapter.version + "-acceptance.md")
            )
            report = self._validation_report or (
                source_report if source_report.is_file() else bundled_report
            )
            try:
                evidence = report.read_text("utf-8")
            except (OSError, UnicodeError):
                evidence = ""
            lines = {line.strip() for line in evidence.splitlines()}
            markers = {
                "- production_profile: verified",
                "- cipher: pass",
                "- schema: pass",
                "- messages: pass",
            }
            if not (
                adapter.real_database_verified
                and (
                    adapter.message.real_database_verified
                    if adapter.message is not None
                    else bool(
                        is_411365 and adapter.message_semantics_verified
                    )
                )
                and markers.issubset(lines)
            ):
                raise ExportJobError("PROFILE_UNVALIDATED")
        if (
            self._database_role_resolver is None
            and (
                DatabaseRole.MESSAGES not in self._database_roles
                or not self._database_roles[DatabaseRole.MESSAGES]
            )
        ):
            raise ExportJobError("PROFILE_UNVALIDATED")

    @staticmethod
    def _normalize_database_roles(
        database_roles: Mapping[DatabaseRole, Sequence[str]],
    ) -> dict[DatabaseRole, tuple[str, ...]]:
        try:
            normalized = {
                role: tuple(_safe_relative_database(name).as_posix() for name in names)
                for role, names in database_roles.items()
            }
        except (AttributeError, TypeError, ValueError):
            raise ExportJobError("DATABASE_ROLE_INVALID") from None
        if any(not isinstance(role, DatabaseRole) for role in normalized):
            raise ExportJobError("DATABASE_ROLE_INVALID")
        return normalized

    def _resolve_database_roles(
        self, snapshot: SnapshotResult,
    ) -> dict[DatabaseRole, tuple[str, ...]]:
        resolver = self._database_role_resolver
        if resolver is None:
            return dict(self._database_roles)
        try:
            roles = self._normalize_database_roles(resolver(snapshot))
        except ExportJobError:
            raise
        except Exception:
            raise ExportJobError("DATABASE_ROLE_INVALID") from None
        if not roles.get(DatabaseRole.MESSAGES):
            raise ExportJobError("DATABASE_ROLE_INCOMPLETE")
        return roles

    def _check_snapshot_mapping(
        self, snapshot: SnapshotResult, *, require_all: bool = True,
    ) -> None:
        databases = [name.casefold() for name in snapshot.source_hashes if name.casefold().endswith(".db")]
        mapped = [name.casefold() for values in self._database_roles.values() for name in values]
        if (
            not mapped
            or not set(mapped).issubset(databases)
            or (require_all and set(databases) != set(mapped))
            or len(databases) != len(set(databases))
        ):
            raise ExportJobError("DATABASE_ROLE_INCOMPLETE")

    @staticmethod
    def _validate_destinations(request: ExportRequest, account_root: Path) -> None:
        try:
            source = account_root.resolve(strict=True)
            destinations = tuple(
                Path(path).resolve(strict=False) for path in (
                    request.working_root, request.snapshot_root, request.export_root
                )
            )
            if any(_paths_overlap(source, path) for path in destinations):
                raise ExportJobError("INVALID_DESTINATION")
            if any(
                _paths_overlap(left, right)
                for index, left in enumerate(destinations)
                for right in destinations[index + 1:]
            ):
                raise ExportJobError("INVALID_DESTINATION")
        except (OSError, RuntimeError, ValueError):
            raise ExportJobError("INVALID_DESTINATION") from None

    @staticmethod
    def _completed_snapshot(root: Path, source: Path) -> SnapshotResult | None:
        manifest = root / "snapshot.json"
        if not manifest.is_file():
            return None
        try:
            if manifest.stat().st_size > 4 * 1024 * 1024:
                raise ValueError("snapshot manifest too large")
            document = json.loads(manifest.read_text("utf-8"))
            if document.get("state") != "complete":
                return None
            if os.path.normcase(os.path.abspath(document["source"])) != os.path.normcase(os.path.abspath(source)):
                raise ValueError("snapshot belongs to another source")
            entries = document["files"]
            if not isinstance(entries, list) or not entries:
                raise ValueError("snapshot has no files")
            hashes: dict[str, str] = {}
            for entry in entries:
                name, digest = entry["path"], entry["sha256"]
                path = Path(name)
                if (not isinstance(name, str) or path.is_absolute() or ".." in path.parts
                        or not path.parts or name in hashes or not isinstance(digest, str)
                        or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest.casefold())):
                    raise ValueError("invalid snapshot entry")
                hashes[name] = digest
            return SnapshotResult(root, tuple(root / name for name in hashes), hashes)
        except (OSError, TypeError, ValueError, KeyError):
            raise ExportJobError("SNAPSHOT_INVALID") from None

    def _snapshot_destination(self, requested: Path, source: Path, cancel: Event) -> Path:
        base = Path(requested).resolve(strict=False)
        prior = self._completed_snapshot(base, source)
        if prior is None or SnapshotService.verify_source_unchanged(prior, source):
            return base
        self._check_cancel(cancel)
        paths = SnapshotService.enumerate_files(source)
        if not paths:
            raise ExportJobError("NO_DATABASES")
        hashes: dict[str, str] = {}
        for path in paths:
            self._check_cancel(cancel)
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    self._check_cancel(cancel)
                    digest.update(chunk)
            hashes[path.relative_to(source).as_posix()] = digest.hexdigest()
        candidate = SnapshotResult(base, paths, hashes)
        if not SnapshotService.verify_source_unchanged(candidate, source):
            raise ExportJobError("SOURCE_CHANGED")
        encoded = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
        generation = hashlib.sha256(encoded).hexdigest()[:24]
        return base.with_name(base.name + "-gen-" + generation)

    def _decoded_paths(self, snapshot: SnapshotResult) -> dict[str, Path]:
        actual = {
            name.casefold(): name
            for name in snapshot.source_hashes if name.casefold().endswith(".db")
        }
        return {
            configured: (
                snapshot.root.joinpath(*Path(actual[configured.casefold()]).parts).parent
                / ".decoded" / Path(actual[configured.casefold()]).name
            )
            for names in self._database_roles.values() for configured in names
        }

    @staticmethod
    def _decoded_state(paths: Mapping[str, Path], cancel: Event) -> tuple:
        ordered = tuple(sorted(paths.items()))
        def identity() -> tuple:
            entries = []
            for name, path in ordered:
                if cancel.is_set():
                    raise ExportJobError("CANCELLED")
                if path.is_symlink():
                    raise ExportJobError("DECODED_CHANGED")
                resolved = path.resolve(strict=True)
                state = resolved.stat()
                entries.append((name, str(resolved), state.st_dev, state.st_ino,
                                state.st_size, state.st_mtime_ns, state.st_ctime_ns))
            return tuple(entries)
        try:
            before = identity()
            hashes = []
            for _, path in ordered:
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    while chunk := stream.read(1024 * 1024):
                        if cancel.is_set():
                            raise ExportJobError("CANCELLED")
                        digest.update(chunk)
                hashes.append(digest.hexdigest())
            after = identity()
            if before != after:
                raise ExportJobError("DECODED_CHANGED")
            return tuple(zip(before, hashes))
        except (OSError, RuntimeError, ValueError) as error:
            if isinstance(error, ExportJobError) and error.code == "CANCELLED":
                raise
            raise ExportJobError("DECODED_CHANGED") from None

    def _verify_decoded(
        self, decoded: Mapping[str, Path], failed: set[str], expected: tuple | None,
        cancel: Event,
    ) -> None:
        if expected is not None and self._decoded_state(
            {name: path for name, path in decoded.items() if name not in failed}, cancel
        ) != expected:
            raise ExportJobError("DECODED_CHANGED")

    @staticmethod
    def _verify_index(pipeline: MessagePipeline) -> None:
        try:
            pipeline.verify_index()
        except (PipelineError, OSError):
            raise ExportJobError("INDEX_CHANGED") from None

    def _decode(
        self, snapshot: SnapshotResult, material,
        decoded: Mapping[str, Path], cancel: Event,
    ) -> set[str]:
        secrets = {
            name.casefold(): value
            for name, value in material.by_relative_path.items()
        }
        message_only = set(self._database_roles[DatabaseRole.MESSAGES]) - {
            name for role, names in self._database_roles.items()
            if role is not DatabaseRole.MESSAGES for name in names
        }
        failed: set[str] = set()
        for relative, target in sorted(decoded.items()):
            self._check_cancel(cancel)
            source = snapshot.root.joinpath(*Path(relative).parts)
            access_name = (Path("db_storage") / relative).as_posix()
            secret = secrets.get(access_name.casefold())
            if secret is None:
                raise ExportJobError("ACCESS_MATERIAL_INCOMPLETE")
            with secret as active:
                try:
                    self._decoder(
                        source, target, active.reveal(), self._cipher_parameters, cancel
                    )
                except DecodeError as error:
                    if relative not in message_only or error.code not in {
                        "TRUNCATED_PAGE", "AUTHENTICATION_FAILED",
                        "INTEGRITY_CHECK_FAILED", "WAL_TRUNCATED",
                        "WAL_HEADER_INVALID", "WAL_CHECKSUM_FAILED", "WAL_PAGE_INVALID",
                        "WAL_SALT_MISMATCH", "WAL_AUTHENTICATION_FAILED",
                    }:
                        raise
                    target.unlink(missing_ok=True)
                    failed.add(relative)
                    self.last_diagnostics = (*self.last_diagnostics, ShardDiagnostic(
                        relative, "SHARD_DECODE_FAILED", error.code
                    ))
        return failed

    def _contacts(
        self, decoded: Mapping[str, Path], adapter: Wechat411363Adapter,
    ) -> ContactDirectory:
        contacts, members = [], []
        for role, collected, warning in (
            (DatabaseRole.CONTACTS, contacts, "CONTACTS_UNAVAILABLE"),
            (DatabaseRole.GROUP_MEMBERS, members, "GROUP_MEMBERS_UNAVAILABLE"),
        ):
            names = sorted(self._database_roles.get(role, ()), key=str.casefold)
            if not names:
                self.last_diagnostics = (*self.last_diagnostics, ShardDiagnostic(
                    "", warning, "ROLE_NOT_CONFIGURED"
                ))
            for name in names:
                try:
                    directory = load_contact_directory({role: decoded[name]}, adapter)
                except MissingSchemaError:
                    self.last_diagnostics = (*self.last_diagnostics, ShardDiagnostic(
                        name, warning, "REQUIRED_COLUMNS_MISSING"
                    ))
                    continue
                except (SchemaError, sqlite3.DatabaseError, OSError, ValueError) as error:
                    code = "CONTACTS_FAILED" if role is DatabaseRole.CONTACTS else "GROUP_MEMBERS_FAILED"
                    detail = "SCHEMA_ERROR" if isinstance(error, SchemaError) else "DATABASE_ERROR"
                    self.last_diagnostics = (*self.last_diagnostics, ShardDiagnostic(name, code, detail))
                    raise ExportJobError(code, self.last_diagnostics) from None
                collected.extend(
                    directory.contacts if role is DatabaseRole.CONTACTS
                    else directory.group_members
                )
        return ContactDirectory.build(contacts, members)

    @staticmethod
    def _diagnostic_path(pipeline: MessagePipeline) -> Path:
        return pipeline.root / "diagnostics.json"

    def _save_diagnostics(
        self, pipeline: MessagePipeline, identity: InputIdentity,
        diagnostics: Sequence[ShardDiagnostic],
        successful_shards: Sequence[str],
    ) -> None:
        _atomic_json(self._diagnostic_path(pipeline), {
            "input_identity_digest": identity.digest(),
            "successful_shards": sorted(set(successful_shards)),
            "diagnostics": [
                {"relative_path": item.relative_path, "code": item.code, "detail": item.detail}
                for item in diagnostics
            ],
        })

    def _load_diagnostics(
        self, pipeline: MessagePipeline, identity: InputIdentity,
    ) -> tuple[tuple[ShardDiagnostic, ...], tuple[str, ...]]:
        try:
            path = self._diagnostic_path(pipeline)
            if path.is_symlink() or path.stat().st_size > 1024 * 1024:
                raise ValueError("invalid diagnostic ledger")
            document = json.loads(path.read_text("utf-8"))
            if document["input_identity_digest"] != identity.digest():
                raise ValueError("diagnostic identity mismatch")
            entries = document["diagnostics"]
            if not isinstance(entries, list):
                raise ValueError("invalid diagnostics")
            successes = document["successful_shards"]
            configured = {Path(name).name for name in self._database_roles[DatabaseRole.MESSAGES]}
            if (not isinstance(successes, list) or not successes
                    or any(not isinstance(name, str) or name not in configured for name in successes)
                    or len(set(successes)) != len(successes)):
                raise ValueError("invalid successful shards")
            return tuple(ShardDiagnostic(**entry) for entry in entries), tuple(successes)
        except (OSError, ValueError, TypeError, KeyError):
            raise ExportJobError("DIAGNOSTICS_MISSING") from None

    @staticmethod
    def _summary(
        index: NormalizedIndex, application_version: str, adapter_version: str,
        diagnostics: Sequence[ShardDiagnostic] = (),
        successful_shards: Sequence[str] = (),
    ) -> ExportSummary:
        direct: set[str] = set()
        groups: set[str] = set()
        earliest: datetime | None = None
        latest: datetime | None = None
        count = 0
        for row in index.iter_messages():
            target = groups if row.conversation_type.value == "group" else direct
            target.add(row.conversation_id)
            earliest = row.sent_at if earliest is None else min(earliest, row.sent_at)
            latest = row.sent_at if latest is None else max(latest, row.sent_at)
            count += 1
        return ExportSummary(
            application_version, adapter_version, len(direct), len(groups),
            count, earliest, latest, tuple(diagnostics), tuple(successful_shards),
        )

    def _verify(
        self, manifest: Path, snapshot: SnapshotResult,
        discovery: DiscoveryResult, cancel: Event,
    ) -> None:
        self._check_cancel(cancel)
        verification = verify_delivery(manifest, snapshot_root=snapshot.root)
        if not verification.ok:
            raise ExportJobError("VERIFICATION_FAILED")
        if (self._sealed_snapshot is None
                and not SnapshotService.verify_source_unchanged(
                    snapshot, discovery.db_storage
                )):
            raise ExportJobError("SOURCE_CHANGED")
        self._check_cancel(cancel)

    @staticmethod
    def _rank(phase: PipelinePhase | None) -> int:
        return -1 if phase is None else tuple(PipelinePhase).index(phase)

    def _advance(self, pipeline: MessagePipeline, phase: PipelinePhase) -> None:
        if self._rank(pipeline.phase) < self._rank(phase):
            pipeline.advance(phase)

    @staticmethod
    def _check_cancel(cancel: Event) -> None:
        if cancel.is_set():
            raise ExportJobError("CANCELLED")

    @staticmethod
    def _emit(
        progress: Callable[[ProgressEvent], None], phase: PipelinePhase,
        *, resumed: bool = False, message_count: int = 0,
        completed_shards: int = 0,
    ) -> None:
        try:
            status = (
                ProgressStatus.STAGED if phase is PipelinePhase.EXPORTED
                else ProgressStatus.VERIFIED if phase is PipelinePhase.VERIFIED
                else ProgressStatus.COMPLETE
            )
            progress(ProgressEvent(phase, status, resumed, message_count,
                                   completed_shards))
        except Exception:
            # A presentation callback cannot invalidate an already verified run.
            pass

    @staticmethod
    def _discard_stage(stage: Path) -> tuple[str, ...]:
        """Remove only a new, single-level staging directory owned by this run."""
        if not stage.name.startswith((".staging-", ".failed-")) or stage.is_symlink():
            return (stage.name,)
        try:
            for entry in stage.iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    return (entry.name,)
                entry.unlink()
            stage.rmdir()
        except OSError:
            return (stage.name,)
        return ()
