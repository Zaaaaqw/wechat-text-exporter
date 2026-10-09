"""Explicit-account .15.9 validation; only aggregate evidence is published.

This is a validation-only runner outside the application. It does not turn a
candidate into a production profile or write production PASS markers.
"""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
from threading import Event
import time
import uuid

import zstandard

from wtx.access import provider_for
from wtx.access_model import AccessMaterial
from wtx.access_windows import WindowsReadableRegionSource
from wtx.contacts import ContactDirectory
from wtx.compatibility import (
    access_provider_for_version,
    cipher_parameters_for_version,
    profile_for_version,
    schema_adapter_for_version,
)
from wtx.discovery import DiscoveryResult
from wtx.discovery_sources import validate_account_root
from wtx.discovery_windows import WindowsProcessSource
from wtx.export_job import ExportJob, ExportRequest, classify_411365_snapshot_roles
from wtx.manifest import verify_delivery
from wtx.messages import iter_text_messages
from wtx.privacy import SecretBytes
from wtx.schema import (
    DatabaseRole, Wechat411156Adapter, Wechat411159Adapter, open_readonly_database,
    probe_tables, quote_identifier, select_table,
)
from wtx.snapshot import SnapshotService
from wtx.sqlcipher import (
    Wechat411156Adapter as Cipher156, Wechat411159Adapter as Cipher159,
    decode_database,
)


VERSION = "4.1.15.9"
VALIDATION_ROOT = Path(r"D:\WeChatTextExporter-Validation\4.1.15.9")
VALIDATION_ADAPTERS = {
    "4.1.15.6": (Wechat411156Adapter, Cipher156),
    "4.1.15.9": (Wechat411159Adapter, Cipher159),
}
TZ = timezone(timedelta(hours=8))
MAX_CONTENT = 16 * 1024 * 1024


def bind_account(root: Path, processes, version: str = VERSION) -> DiscoveryResult:
    """Require an explicit account root; never pick an account by sort order."""
    root = root.resolve(strict=True)
    if not validate_account_root(root):
        raise RuntimeError("ACCOUNT_ROOT_INVALID")
    try:
        profile_for_version(version)
    except ValueError:
        raise RuntimeError("TARGET_VERSION_UNSUPPORTED") from None
    if not processes or any(item.version != version for item in processes):
        raise RuntimeError("TARGET_VERSION_NOT_RUNNING")
    executables = {item.executable.resolve() for item in processes}
    hints = {item.account_id.casefold() for item in processes if item.account_id}
    if len(executables) != 1 or len(hints) > 1:
        raise RuntimeError("PROCESS_OR_ACCOUNT_AMBIGUOUS")
    if hints and hints != {root.name.casefold()}:
        raise RuntimeError("ACCOUNT_MISMATCH")
    process = min(processes, key=lambda item: item.pid)
    return DiscoveryResult(process.executable, version, process.pid,
        root.name, root, root / "db_storage")


def _text(value) -> str:
    if value is None:
        return ""
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    if len(raw) > MAX_CONTENT:
        raise ValueError("CONTENT_LIMIT")
    if raw.startswith(b"\x28\xb5\x2f\xfd"):
        with zstandard.ZstdDecompressor().stream_reader(raw) as stream:
            raw = stream.read(MAX_CONTENT + 1)
        if len(raw) > MAX_CONTENT:
            raise ValueError("CONTENT_LIMIT")
    try:
        return raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return raw.decode("gbk").replace("\r\n", "\n")


def _source_content(plain, compressed) -> str:
    # Independent implementation of the candidate precedence rule. Ambiguous
    # or malformed source rows fail acceptance rather than disappear silently.
    if compressed is not None:
        raw = compressed.encode() if isinstance(compressed, str) else bytes(compressed)
        if raw.startswith(b"\x28\xb5\x2f\xfd"):
            try:
                result = _text(raw)
                if result:
                    return result
            except (ValueError, zstandard.ZstdError):
                pass
    if plain is not None:
        result = _text(plain)
        if result:
            return result
    return _text(compressed)


def _row_digest(conversation, sender, sent_at, content) -> str:
    canonical = json.dumps((conversation, sender, sent_at.isoformat(), content),
        ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def check_shard(path: Path, adapter) -> dict:
    """SQL oracle vs parser multiset: conversation, sender, time and text.

    Private row digests exist in memory only; persisted results are counts.
    """
    expected = Counter()
    tables = 0
    source_text_rows = 0
    empty_text_rows = 0
    shape_profiles = set()
    with closing(open_readonly_database(path)) as connection:
        names = {}
        ignored_name_rows = 0
        for raw_rowid, raw_name in connection.execute(
                "SELECT rowid, user_name FROM Name2Id"):
            try:
                rowid = int(raw_rowid)
                name = _text(raw_name).strip()
            except (TypeError, ValueError, OverflowError):
                ignored_name_rows += 1
                continue
            if not name:
                ignored_name_rows += 1
                continue
            names.setdefault(rowid, name)
        if not names:
            raise ValueError("NAME2ID_INVALID")
        conversations = {hashlib.md5(value.encode()).hexdigest(): value
            for value in names.values()}
        profile = adapter.table(DatabaseRole.MESSAGES)
        for shape in probe_tables(connection):
            if not re.fullmatch(r"Msg_[0-9a-fA-F]{32}", shape.table_name):
                continue
            profile.resolved_columns(shape)
            shape_profiles.add(shape.columns)
            conversation = conversations.get(shape.table_name[4:].lower())
            if conversation is None:
                raise ValueError("CONVERSATION_MAPPING_MISSING")
            tables += 1
            query = ("SELECT real_sender_id, create_time, message_content, compress_content "
                "FROM " + quote_identifier(shape.table_name)
                + " WHERE (CAST(local_type AS INTEGER) & 65535) = 1")
            for sender_rowid, timestamp, plain, compressed in connection.execute(query):
                source_text_rows += 1
                content = _source_content(plain, compressed)
                prefix, marker, body = content.partition(":\n")
                is_prefix = (bool(marker) and 0 < len(prefix) <= 100
                    and re.fullmatch(r"(?:wxid_[a-z0-9]{6,40}|gh_[a-z0-9_]{3,40}|[a-zA-Z][a-zA-Z0-9_]{3,40})", prefix) is not None
                    and prefix in names.values())
                sender = prefix if is_prefix else names.get(int(sender_rowid))
                content = body if is_prefix else content
                if not content:
                    empty_text_rows += 1
                    continue
                if sender is None:
                    raise ValueError("MISSING_SENDER")
                epoch = int(timestamp)
                sent_at = datetime.fromtimestamp(epoch / 1000 if abs(epoch) >= 10**11
                    else epoch, TZ)
                expected[_row_digest(conversation, sender, sent_at, content)] += 1
    result = iter_text_messages([path], ContactDirectory.build((), ()), adapter)
    observed = Counter(_row_digest(row.conversation_id, row.sender_id, row.sent_at,
        row.content) for row in result.messages)
    if result.diagnostics or not tables or observed != expected:
        raise ValueError("MESSAGE_SEMANTICS_MISMATCH")
    canonical = json.dumps(sorted(shape_profiles), separators=(",", ":"))
    return {"message_tables": tables, "source_text_rows": source_text_rows,
        "empty_text_rows": empty_text_rows, "parsed_text_rows": sum(observed.values()),
        "ignored_name_rows": ignored_name_rows,
        "sender_time_content_parity": True,
        "schema_fingerprint": hashlib.sha256(canonical.encode()).hexdigest()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="4.1.15.x independent live acceptance")
    parser.add_argument("--account-root", required=True, type=Path)
    parser.add_argument("--target-version", default=VERSION,
        help="exact version or 'auto' for the universal exporter")
    parser.add_argument("--preflight", action="store_true",
        help="metadata only: no process-memory reading and no file writes")
    parser.add_argument("--export-mode", action="store_true",
        help="run the verified pipeline and publish a user-facing export")
    parser.add_argument("--output-root", type=Path,
        help="explicit parent for export/validation run directories")
    args = parser.parse_args(argv)
    material = None
    pipeline_secrets = {}
    decoded = []
    try:
        processes = WindowsProcessSource().running_wechat()
        target_version = args.target_version
        if target_version == "auto":
            versions = {item.version for item in processes}
            if len(versions) != 1:
                raise RuntimeError("TARGET_VERSION_AMBIGUOUS")
            target_version = next(iter(versions))
        profile = profile_for_version(target_version)
        cipher_parameters = cipher_parameters_for_version(target_version)
        validation_root = (args.output_root if args.output_root is not None else
            (VALIDATION_ROOT if target_version == VERSION else
             VALIDATION_ROOT.parent / target_version))
        discovery = bind_account(args.account_root, processes, target_version)
        print("TARGET_VERSION=" + target_version, flush=True)
        print("COMPATIBILITY_PROFILE=" + profile.label.upper(), flush=True)
        print("PROFILE_REFERENCE=" + profile.schema_reference, flush=True)
        print("EXPLICIT_ACCOUNT_BOUND=YES", flush=True)
        if args.preflight:
            print("METADATA_PREFLIGHT=PASS", flush=True)
            return 0
        resolved_validation_root = validation_root.resolve(strict=False)
        if (resolved_validation_root == discovery.account_root
                or discovery.account_root in resolved_validation_root.parents
                or resolved_validation_root in discovery.account_root.parents):
            raise ValueError("INVALID_DESTINATION")
        cancel = Event()
        region_source = WindowsReadableRegionSource()
        provider = (
            provider_for(target_version, region_source=region_source)
            if profile.exact and target_version == profile.access_reference
            else access_provider_for_version(
                target_version, region_source=region_source
            )
        )
        material = provider.collect(discovery, cancel)
        telemetry_reader = getattr(region_source, "telemetry", None)
        telemetry = telemetry_reader() if telemetry_reader is not None else {}
        expected_count = len(tuple(discovery.db_storage.rglob("*.db")))
        print("DATABASES_ON_DISK=" + str(expected_count), flush=True)
        print("AUTHENTICATED_DATABASES=" + str(len(material.by_relative_path)), flush=True)
        print("ACCESS_OUTCOME=" + material.outcome.value.upper(), flush=True)
        print("ACCESS_DIAGNOSTICS=" + ",".join(sorted({
            item.code for item in material.diagnostics
        })), flush=True)
        print("PROCESS_CANDIDATES=" + str(telemetry.get("candidate_processes", 0)), flush=True)
        print("PROCESS_OPENED=" + str(telemetry.get("opened_processes", 0)), flush=True)
        print("PROCESS_OPEN_FAILED=" + str(telemetry.get("open_failures", 0)), flush=True)
        print("READABLE_REGIONS=" + str(telemetry.get("readable_regions", 0)), flush=True)
        print("VIRTUAL_QUERY_FAILED=" + str(telemetry.get("virtual_query_failures", 0)), flush=True)
        print("REGION_READ_SUCCEEDED=" + str(telemetry.get("read_successes", 0)), flush=True)
        print("REGION_READ_FAILED=" + str(telemetry.get("read_failures", 0)), flush=True)
        if material.outcome.value != "ready" or len(material.by_relative_path) != expected_count:
            raise RuntimeError("ACCESS_INCOMPLETE")
        snapshot_service = SnapshotService()
        run_prefix = ("export-" + datetime.now(TZ).strftime("%Y%m%d-%H%M%S")
            if args.export_mode else "run")
        run_root = validation_root / (run_prefix + "-" + uuid.uuid4().hex[:8])
        if args.export_mode:
            print("CREATING_STABLE_SNAPSHOT=WHILE_LOGGED_IN", flush=True)
            snapshot = snapshot_service.create(
                discovery, run_root / "snapshot", cancel,
                allow_wechat_running=True,
            )
        else:
            print("ACCESS_READY_CLOSE_WECHAT", flush=True)
            deadline = time.monotonic() + 600
            while snapshot_service.wechat_running():
                if time.monotonic() >= deadline:
                    raise RuntimeError("EXIT_WAIT_TIMEOUT")
                time.sleep(1)
            snapshot = snapshot_service.create(
                discovery, run_root / "snapshot", cancel
            )
        adapter = schema_adapter_for_version(target_version)
        roles = classify_411365_snapshot_roles(snapshot)
        if not roles[DatabaseRole.CONTACTS] or not roles[DatabaseRole.MESSAGES]:
            raise RuntimeError("REQUIRED_DATABASE_ROLE_MISSING")
        message_evidence = []
        database_count = 0
        requires_semantic_probe = not args.export_mode or not profile.exact
        for relative in sorted(snapshot.source_hashes):
            if not relative.lower().endswith(".db"):
                continue
            access_name = "db_storage/" + relative
            secret = material.by_relative_path[access_name]
            with secret as active:
                pipeline_secrets[access_name] = SecretBytes(active.reveal())
                if requires_semantic_probe:
                    source = snapshot.root / relative
                    target = source.parent / ".probe-plaintext" / source.name
                    decoded.append(target)
                    decode_database(source, target, active.reveal(),
                        cipher_parameters, cancel)
            database_count += 1
            if requires_semantic_probe:
                if relative in roles[DatabaseRole.CONTACTS]:
                    with closing(open_readonly_database(target)) as connection:
                        shapes = probe_tables(connection)
                        select_table(shapes, adapter.table(DatabaseRole.CONTACTS))
                        select_table(shapes, adapter.table(DatabaseRole.GROUP_MEMBERS))
                if relative in roles[DatabaseRole.MESSAGES]:
                    message_evidence.append(check_shard(target, adapter))
                target.unlink()
        if (not profile.exact and not any(
                item["parsed_text_rows"] > 0 for item in message_evidence)):
            raise RuntimeError("SEMANTIC_EVIDENCE_EMPTY")
        if requires_semantic_probe:
            print("CIPHER_SCHEMA_SEMANTICS=PASS", flush=True)
        if args.export_mode:
            print("SEALED_SNAPSHOT_READY=YES", flush=True)
        pipeline_material = AccessMaterial(pipeline_secrets,
            adapter_version=material.adapter_version)

        class MaterialProvider:
            def collect(self, _discovery, _cancel):
                return pipeline_material

        # Validation-only bypass of the production evidence gate. All remaining
        # production pipeline checks run unchanged, including source hashes,
        # snapshot reuse, integrity, format parity and delivery verification.
        job = ExportJob(schema_adapter=adapter, cipher_parameters=cipher_parameters,
            database_role_resolver=classify_411365_snapshot_roles,
            discover=lambda _request: discovery, access_provider=MaterialProvider(),
            synthetic_fixture=True, sealed_snapshot=snapshot,
            application_version=target_version)
        request = ExportRequest(run_root / "work", snapshot.root, run_root / "exports",
            expected_account_id=discovery.account_id, expected_account_root=discovery.account_root)
        summary = job.run(request, lambda event: print("PHASE=" + event.phase.value,
            flush=True), cancel)
        if job.last_cleanup_failures:
            raise RuntimeError("EXPORT_CLEANUP_FAILED")
        if (requires_semantic_probe and
                (summary.diagnostics or summary.total_message_count != sum(
                    item["parsed_text_rows"] for item in message_evidence))):
            raise RuntimeError("FULL_EXPORT_COUNT_OR_DIAGNOSTIC_MISMATCH")
        delivery = job.last_delivery
        if delivery is None or not verify_delivery(delivery / "manifest.json",
            snapshot_root=snapshot.root).ok:
            raise RuntimeError("DELIVERY_VERIFICATION_FAILED")
        evidence = {"application_version": target_version,
            "adapter_version": material.adapter_version,
            "validation_only_gate_bypass": True, "production_enabled": False,
            "authenticated_databases": expected_count,
            "decoded_integrity_checked_databases": database_count,
            "snapshot_files": len(snapshot.files), "message_shards": message_evidence,
            "total_message_count": summary.total_message_count,
            "direct_chats": summary.single_conversation_count,
            "group_chats": summary.group_conversation_count,
            "diagnostics": len(summary.diagnostics), "delivery_verified": True,
            "manifest_sha256": hashlib.sha256((delivery / "manifest.json").read_bytes()).hexdigest()}
        path = run_root / ("export-evidence.json" if args.export_mode
            else "acceptance-evidence.json")
        path.write_text(json.dumps(evidence, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
        if args.export_mode:
            print("EXPORT_STATUS=PASS", flush=True)
            print("EXPORTED_MESSAGES=" + str(summary.total_message_count), flush=True)
            print("EXPORT_FOLDER=" + str(delivery), flush=True)
            print("EXPORT_MANIFEST=" + str(delivery / "manifest.json"), flush=True)
        else:
            print("LIVE_ACCEPTANCE=PASS", flush=True)
            print("AGGREGATE_EVIDENCE=" + str(path), flush=True)
        return 0
    except Exception as error:
        # Exception messages may include private paths. Emit a type only.
        print(("EXPORT_STATUS=INCOMPLETE" if args.export_mode
            else "LIVE_ACCEPTANCE=INCOMPLETE"), flush=True)
        print("ERROR_TYPE=" + type(error).__name__, flush=True)
        code = getattr(error, "code", "VALIDATION_STEP_FAILED")
        if (type(error) in (ValueError, RuntimeError) and error.args
                and isinstance(error.args[0], str)
                and re.fullmatch(r"[A-Z0-9_]{1,64}", error.args[0])):
            code = error.args[0]
        print("ERROR_CODE=" + code if re.fullmatch(r"[A-Z0-9_]{1,64}", code)
            else "ERROR_CODE=VALIDATION_STEP_FAILED", flush=True)
        return 2
    finally:
        if material is not None:
            material.clear()
        for secret in pipeline_secrets.values():
            secret.clear()
        cleanup_failed = False
        for target in decoded:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            print("ERROR_CODE=PLAINTEXT_CLEANUP_FAILED", flush=True)
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
