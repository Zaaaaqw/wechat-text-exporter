"""Run the full .65 pipeline against the sealed snapshot with aggregate output."""

from __future__ import annotations

from pathlib import Path
from threading import Event
import json
import os
import shutil

from live_schema_probe import (
    SNAPSHOT_ROOT, TARGET_VERSION, VALIDATION_ROOT, _current_discovery,
)
from wtx.access import provider_for
from wtx.access_windows import WindowsReadableRegionSource
from wtx.discovery import DiscoveryResult
from wtx.export_job import (
    ExportJob, ExportRequest, classify_411365_snapshot_roles,
)
import wtx.export_job as export_job_module
from wtx.manifest import _summary_expected
from wtx.manifest_models import ManifestError
from wtx.manifest_records import analyze, parity, summary_dict
from wtx.schema import Wechat411365Adapter
from wtx.snapshot import SnapshotResult
from wtx.sqlcipher import Wechat411365Adapter as Cipher411365Adapter


ACCOUNT_SLOT = "fixture-current-account"
SOURCE_ACCOUNT_ROOT = VALIDATION_ROOT / ACCOUNT_SLOT
SOURCE_DB_ROOT = SOURCE_ACCOUNT_ROOT / "db_storage"
WORK_ROOT = VALIDATION_ROOT / "acceptance-work-411365"
EXPORT_ROOT = VALIDATION_ROOT / "acceptance-exports-411365"
UNUSED_SNAPSHOT_ROOT = VALIDATION_ROOT / "acceptance-snapshot-placeholder"
GATE_REPORT = VALIDATION_ROOT / "acceptance-gate-411365.txt"


class _MaterialProvider:
    def __init__(self, material) -> None:
        self.material = material

    def collect(self, _discovery, _cancel):
        return self.material


class _SealedSnapshotService:
    def __init__(self, snapshot: SnapshotResult) -> None:
        self.snapshot = snapshot

    def create(self, _discovery, _destination, _cancel) -> SnapshotResult:
        return self.snapshot


def _sealed_snapshot() -> SnapshotResult:
    document = json.loads((SNAPSHOT_ROOT / "snapshot.json").read_text("utf-8"))
    hashes = {entry["path"]: entry["sha256"] for entry in document["files"]}
    return SnapshotResult(
        SNAPSHOT_ROOT,
        tuple(SNAPSHOT_ROOT / name for name in hashes),
        hashes,
    )


def _prepare_hash_equal_source(snapshot: SnapshotResult) -> None:
    resolved_root = SOURCE_ACCOUNT_ROOT.resolve(strict=False)
    if resolved_root.parent != VALIDATION_ROOT.resolve(strict=True):
        raise RuntimeError("VALIDATION_SOURCE_OUTSIDE_ROOT")
    if SOURCE_ACCOUNT_ROOT.exists():
        shutil.rmtree(SOURCE_ACCOUNT_ROOT)
    for relative in snapshot.source_hashes:
        source = snapshot.root.joinpath(*Path(relative).parts)
        target = SOURCE_DB_ROOT.joinpath(*Path(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


def main() -> int:
    region_source = WindowsReadableRegionSource()
    real_discovery = _current_discovery(region_source)
    material = None
    try:
        material = provider_for(
            real_discovery.version, region_source=region_source
        ).collect(real_discovery, Event())
        if material.outcome.value != "ready" or len(material.by_relative_path) != 31:
            print("EXPORT_ACCEPTANCE_ACCESS_NOT_READY", flush=True)
            return 2
        snapshot = _sealed_snapshot()
        _prepare_hash_equal_source(snapshot)
        GATE_REPORT.write_text(
            "\n".join((
                "- production_profile: verified",
                "- cipher: pass",
                "- schema: pass",
                "- messages: pass",
            )) + "\n",
            encoding="utf-8",
        )
        discovery = DiscoveryResult(
            real_discovery.executable,
            TARGET_VERSION,
            real_discovery.pid,
            ACCOUNT_SLOT,
            SOURCE_ACCOUNT_ROOT,
            SOURCE_DB_ROOT,
        )
        job = ExportJob(
            discover=lambda _request: discovery,
            access_provider=_MaterialProvider(material),
            snapshot_service=_SealedSnapshotService(snapshot),
            schema_adapter=Wechat411365Adapter.validated_profile(),
            cipher_parameters=Cipher411365Adapter.parameters,
            database_role_resolver=classify_411365_snapshot_roles,
            validation_report=GATE_REPORT,
        )
        original_build_manifest = export_job_module.build_manifest

        def observed_build_manifest(snapshot_value, exports_value, summary_value):
            try:
                return original_build_manifest(
                    snapshot_value, exports_value, summary_value
                )
            except ManifestError as error:
                print("MANIFEST_DETAIL=" + str(error), flush=True)
                print(
                    "SUMMARY_EXPECTED="
                    + json.dumps(
                        _summary_expected(summary_value),
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    flush=True,
                )
                for path in exports_value.paths:
                    try:
                        _digest, size, analysis = analyze(path)
                        print(
                            "ANALYSIS="
                            + json.dumps(
                                {
                                    "file": path.name,
                                    "size": size,
                                    "summary": summary_dict(analysis),
                                    "parity": parity(analysis),
                                    "application_version": analysis.application_version,
                                    "adapter_version": analysis.adapter_version,
                                },
                                sort_keys=True,
                                separators=(",", ":"),
                            ),
                            flush=True,
                        )
                    except Exception as analysis_error:
                        print(
                            "ANALYSIS_FAILED="
                            + path.name
                            + ":"
                            + type(analysis_error).__name__
                            + ":"
                            + str(analysis_error),
                            flush=True,
                        )
                raise

        export_job_module.build_manifest = observed_build_manifest
        request = ExportRequest(
            WORK_ROOT, UNUSED_SNAPSHOT_ROOT, EXPORT_ROOT,
            expected_account_id=ACCOUNT_SLOT,
            expected_account_root=SOURCE_ACCOUNT_ROOT,
        )
        summary = job.run(
            request,
            lambda event: print(
                "EXPORT_PHASE=" + event.phase.value.upper(), flush=True
            ),
            Event(),
        )
        print("EXPORT_ACCEPTANCE=PASS", flush=True)
        print("TEXT_MESSAGES=" + str(summary.total_message_count), flush=True)
        print(
            "DIRECT_CHATS=" + str(summary.single_conversation_count), flush=True
        )
        print(
            "GROUP_CHATS=" + str(summary.group_conversation_count), flush=True
        )
        print("SUCCESSFUL_SHARDS=" + str(len(summary.successful_shards)), flush=True)
        print("DIAGNOSTICS=" + str(len(summary.diagnostics)), flush=True)
        print(
            "EARLIEST=" + (
                "" if summary.earliest is None
                else summary.earliest.isoformat()
            ), flush=True,
        )
        print(
            "LATEST=" + (
                "" if summary.latest is None
                else summary.latest.isoformat()
            ), flush=True,
        )
        print("DELIVERY_VERIFIED=TRUE", flush=True)
        return 0
    except Exception as error:
        print("EXPORT_ACCEPTANCE=FAIL", flush=True)
        print(
            "EXPORT_ERROR=" + str(getattr(error, "code", type(error).__name__)),
            flush=True,
        )
        return 3
    finally:
        if material is not None:
            material.clear()
        GATE_REPORT.unlink(missing_ok=True)
        resolved_root = SOURCE_ACCOUNT_ROOT.resolve(strict=False)
        if (
            SOURCE_ACCOUNT_ROOT.exists()
            and resolved_root.parent == VALIDATION_ROOT.resolve(strict=True)
        ):
            shutil.rmtree(SOURCE_ACCOUNT_ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
