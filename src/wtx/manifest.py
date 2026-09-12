"""Deterministic, privacy-minimal export manifests and independent verification."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
from typing import BinaryIO

from .manifest_files import (
    batch_mismatches,
    parent_identities,
    read_verified,
    safe_relative,
)
from .manifest_models import ExportResult, ExportSummary, ManifestError, VerificationResult
from .manifest_records import analyze, parity, strict_json_loads, summary_dict
from .pipeline import (
    _atomic_replace,
    _delete_pipeline_file,
    _owned_path,
    _publication_lock,
    _verified_pipeline_file,
)
from .snapshot import SnapshotResult


MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MANIFEST_VERSION = 1
EXPORT_NAMES = ("messages.csv", "messages.html", "messages.json")
TZ8 = timezone(timedelta(hours=8))


def _summary_expected(summary: ExportSummary) -> dict[str, object]:
    def local(value: datetime | None) -> str | None:
        if value is None:
            return None
        return value.astimezone(TZ8).isoformat(timespec="microseconds")

    return {
        "single_conversation_count": summary.single_conversation_count,
        "group_conversation_count": summary.group_conversation_count,
        "total_message_count": summary.total_message_count,
        "earliest": local(summary.earliest),
        "latest": local(summary.latest),
    }


def build_manifest(
    snapshot: SnapshotResult, exports: ExportResult, summary: ExportSummary
) -> dict:
    """Recompute all public integrity data and reject disagreement."""

    try:
        root = exports.root
        by_name = {path.name: Path(os.path.abspath(path)) for path in exports.paths}
        if set(by_name) != set(EXPORT_NAMES) or any(
            path.parent != root for path in by_name.values()
        ):
            raise ValueError("unexpected export paths")
        output_entries, analyses = {}, {}
        for name in EXPORT_NAMES:
            digest, size, analysis = analyze(by_name[name])
            output_entries[name] = {"sha256": digest, "size": size}
            analyses[name] = analysis
    except (OSError, ValueError):
        raise ManifestError("unsafe export file") from None

    baseline = analyses["messages.csv"]
    if any(
        parity(value) != parity(baseline)
        or summary_dict(value) != summary_dict(baseline)
        for value in analyses.values()
    ):
        raise ManifestError("manifest inputs disagree")
    if summary_dict(baseline) != _summary_expected(summary):
        raise ManifestError("manifest inputs disagree")
    for name in ("messages.html", "messages.json"):
        value = analyses[name]
        if (
            value.application_version != summary.application_version
            or value.adapter_version != summary.adapter_version
        ):
            raise ManifestError("manifest inputs disagree")

    try:
        snapshot_root = Path(os.path.abspath(snapshot.root))
        expected_paths = {
            snapshot_root.joinpath(*safe_relative(name)): name
            for name in snapshot.source_hashes
        }
        supplied = {Path(os.path.abspath(path)) for path in snapshot.files}
        if (
            len(expected_paths) != len(snapshot.source_hashes)
            or len(supplied) != len(snapshot.files)
            or supplied != set(expected_paths)
        ):
            raise ValueError("snapshot files disagree")
        source_entries = {}
        for path, name in sorted(expected_paths.items(), key=lambda item: item[1]):
            digest, size, _ = read_verified(path)
            expected = snapshot.source_hashes[name].casefold()
            if digest != expected or len(expected) != 64:
                raise ManifestError("snapshot hash mismatch")
            source_entries[name] = {"sha256": digest, "size": size}
    except ManifestError:
        raise
    except (AttributeError, OSError, ValueError):
        raise ManifestError("unsafe snapshot file") from None

    final_files = [
        ("export/" + name, by_name[name], entry["sha256"], entry["size"])
        for name, entry in output_entries.items()
    ] + [
        ("source/" + name, path, source_entries[name]["sha256"], source_entries[name]["size"])
        for path, name in expected_paths.items()
    ]
    if batch_mismatches(final_files):
        raise ManifestError("manifest inputs changed")

    return {
        "manifest_version": MANIFEST_VERSION,
        "application_version": summary.application_version,
        "adapter_version": summary.adapter_version,
        "summary": summary_dict(baseline),
        "sources": source_entries,
        "exports": {name: output_entries[name] for name in sorted(output_entries)},
        "parity": parity(baseline),
    }


def write_manifest_atomic(manifest: dict, destination: Path) -> Path:
    """Durably replace ``manifest.json`` without endangering a prior copy."""

    destination = Path(os.path.abspath(destination))
    partial_owned = False
    partial_identity = None
    try:
        if destination.name != "manifest.json" or not destination.parent.is_dir():
            raise ValueError("invalid destination")
        parents = parent_identities(destination)
        if not _valid_manifest(manifest):
            raise ValueError("invalid manifest")
        encoded = (
            json.dumps(
                manifest,
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise ValueError("manifest too large")
        root = destination.parent
        partial = _owned_path(root, "manifest.json.partial")
        with _publication_lock(root):
            if partial.exists() and _delete_pipeline_file(partial) is not None:
                raise ValueError("unsafe stale partial")
            exists, current_identity = _verified_pipeline_file(destination)
            if exists and current_identity is None:
                raise ValueError("unsafe existing manifest")
            with partial.open("xb") as target:
                partial_owned = True
                opened = os.fstat(target.fileno())
                linked = os.lstat(partial)
                partial_identity = (opened.st_dev, opened.st_ino)
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or opened.st_nlink != 1
                    or (opened.st_dev, opened.st_ino)
                    != (linked.st_dev, linked.st_ino)
                ):
                    raise ValueError("unsafe partial")
                target.write(encoded)
                target.flush()
                os.fsync(target.fileno())
            valid, identity = _verified_pipeline_file(partial)
            if not valid or identity != partial_identity:
                raise ValueError("partial changed")
            exists_after, identity_after = _verified_pipeline_file(destination)
            if exists_after != exists or identity_after != current_identity:
                raise ValueError("destination changed")
            if parent_identities(destination) != parents:
                raise ValueError("destination parent changed")
            _atomic_replace(partial, destination)
            partial_owned = False
        return destination
    except BaseException as error:
        if partial_owned:
            try:
                _delete_pipeline_file(partial, partial_identity)
            except BaseException:
                pass
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        raise ManifestError("manifest write failed") from None


def _manifest_document(source: BinaryIO) -> object:
    data = source.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest too large")
    return strict_json_loads(data.decode("utf-8"))


def _valid_entry(entry: object) -> bool:
    if not isinstance(entry, dict) or set(entry) != {"sha256", "size"}:
        return False
    digest, size = entry.get("sha256"), entry.get("size")
    return (
        isinstance(digest, str)
        and len(digest) == 64
        and all(char in "0123456789abcdef" for char in digest)
        and type(size) is int
        and size >= 0
    )


def _valid_manifest(document: object) -> bool:
    if not isinstance(document, dict) or set(document) != {
        "manifest_version",
        "application_version",
        "adapter_version",
        "summary",
        "sources",
        "exports",
        "parity",
    }:
        return False
    if (
        type(document.get("manifest_version")) is not int
        or document.get("manifest_version") != MANIFEST_VERSION
        or any(
            not isinstance(document.get(key), str) or not document.get(key)
            for key in ("application_version", "adapter_version")
        )
    ):
        return False
    summary, parity_value = document.get("summary"), document.get("parity")
    if not isinstance(summary, dict) or set(summary) != {
        "single_conversation_count",
        "group_conversation_count",
        "total_message_count",
        "earliest",
        "latest",
    }:
        return False
    counts = tuple(summary.get(key) for key in (
        "single_conversation_count", "group_conversation_count", "total_message_count"
    ))
    if (
        any(type(value) is not int or value < 0 for value in counts)
        or counts[0] + counts[1] > counts[2]
    ):
        return False
    times = summary.get("earliest"), summary.get("latest")
    if (times[0] is None) != (times[1] is None):
        return False
    try:
        if any(
            value is not None
            and (
                datetime.fromisoformat(value).utcoffset() != timedelta(hours=8)
                or datetime.fromisoformat(value).isoformat(timespec="microseconds") != value
            )
            for value in times
        ):
            return False
    except (TypeError, ValueError):
        return False
    if (counts[2] == 0) != (times == (None, None)) or (
        times[0] is not None and times[0] > times[1]
    ):
        return False
    if not isinstance(parity_value, dict) or set(parity_value) != {
        "record_count", "ordered_sha256", "multiset_sha256"
    }:
        return False
    if parity_value.get("record_count") != counts[2]:
        return False
    if not all(
        isinstance(parity_value.get(key), str)
        and len(parity_value[key]) == 64
        and all(char in "0123456789abcdef" for char in parity_value[key])
        for key in ("ordered_sha256", "multiset_sha256")
    ):
        return False
    exports, sources = document.get("exports"), document.get("sources")
    if (
        not isinstance(exports, dict)
        or set(exports) != set(EXPORT_NAMES)
        or tuple(exports) != tuple(sorted(exports))
        or not isinstance(sources, dict)
        or not sources
        or tuple(sources) != tuple(sorted(sources))
    ):
        return False
    try:
        return all(_valid_entry(entry) for entry in exports.values()) and all(
            safe_relative(name) and _valid_entry(entry)
            for name, entry in sources.items()
        )
    except ValueError:
        return False


def verify_delivery(
    manifest_path: Path, *, snapshot_root: Path | None = None
) -> VerificationResult:
    """Independently recompute export parity and, when located, snapshot hashes.

    The snapshot root is supplied by the caller rather than recorded in the
    manifest, so the manifest never exposes an absolute source directory.
    """

    path = Path(os.path.abspath(manifest_path))
    try:
        manifest_digest, manifest_size, document = read_verified(
            path, _manifest_document, maximum=MAX_MANIFEST_BYTES
        )
    except (OSError, ValueError, json.JSONDecodeError, UnicodeError):
        return VerificationResult(False, (path.name,), ("manifest invalid",))
    if not isinstance(document, dict):
        return VerificationResult(False, (path.name,), ("manifest invalid",))
    exports, sources = document.get("exports"), document.get("sources")
    if not isinstance(exports, dict) or not isinstance(sources, dict):
        return VerificationResult(False, (path.name,), ("manifest invalid",))
    unsafe = []
    for name in tuple(exports) + tuple(sources):
        try:
            safe_relative(name)
        except ValueError:
            unsafe.append(str(name))
    if unsafe:
        return VerificationResult(
            False, tuple(sorted(set(unsafe))), ("unsafe manifest path",)
        )
    if not _valid_manifest(document):
        return VerificationResult(False, (path.name,), ("manifest invalid",))
    expected_summary = document.get("summary")
    expected_parity = document.get("parity")
    versions = (
        document.get("application_version"),
        document.get("adapter_version"),
    )
    mismatches = []
    for name in EXPORT_NAMES:
        try:
            digest, size, analysis = analyze(path.parent / name)
            entry = exports[name]
            if digest != entry["sha256"] or size != entry["size"]:
                mismatches.append(name)
                continue
            if (
                summary_dict(analysis) != expected_summary
                or parity(analysis) != expected_parity
            ):
                mismatches.append(name)
                continue
            if name != "messages.csv" and (
                analysis.application_version,
                analysis.adapter_version,
            ) != versions:
                mismatches.append(name)
        except (OSError, ValueError, UnicodeError, csv.Error):
            mismatches.append(name)
    final_entries = [(path.name, path, manifest_digest, manifest_size)]
    final_entries.extend(
        (name, path.parent / name, exports[name]["sha256"], exports[name]["size"])
        for name in EXPORT_NAMES
    )
    if snapshot_root is not None:
        root = Path(os.path.abspath(snapshot_root))
        final_entries.extend(
            (
                name,
                root.joinpath(*safe_relative(name)),
                sources[name]["sha256"],
                sources[name]["size"],
            )
            for name in sources
        )
    mismatches.extend(batch_mismatches(final_entries))
    found = set(mismatches)
    ordered = (
        ((path.name,) if path.name in found else ())
        + tuple(name for name in EXPORT_NAMES if name in found)
        + tuple(name for name in sources if name in found)
    )
    diagnostics = () if not ordered else ("integrity or parity mismatch",)
    if snapshot_root is None:
        diagnostics += ("SNAPSHOT_ROOT_REQUIRED",)
    return VerificationResult(not diagnostics, ordered, diagnostics)
