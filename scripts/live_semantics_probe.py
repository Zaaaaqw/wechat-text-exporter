"""Aggregate-only WeChat 4.1.13.65 message semantics probe.

The probe reads authenticated snapshot rows but emits no identifiers, table
hashes, message bodies, source paths, or secrets. Decoded temporary databases
are deleted after each shard.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from threading import Event
import hashlib
import json
import re
import sqlite3
import zstandard

from live_schema_probe import (
    SNAPSHOT_ROOT, TARGET_VERSION, VALIDATION_ROOT, _current_discovery,
)
from wtx.access import provider_for
from wtx.access_windows import WindowsReadableRegionSource
from wtx.snapshot import SnapshotService
from wtx.sqlcipher import Wechat411365Adapter, decode_database


_MESSAGE_TABLE = re.compile(r"^Msg_([0-9A-Fa-f]{32})$")
_SENDER_ID = re.compile(
    r"(?:wxid_[a-z0-9]{6,40}|gh_[a-z0-9_]{3,40}|[a-zA-Z][a-zA-Z0-9_]{3,40})"
)


def _text(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    return "" if value is None else str(value)


def _prefix(value: object) -> str | None:
    raw = bytes(value) if isinstance(value, (bytes, bytearray, memoryview)) else None
    if raw is not None and raw.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            raw = zstandard.ZstdDecompressor().decompress(
                raw, max_output_size=16 * 1024 * 1024
            )
        except zstandard.ZstdError:
            return None
        text = raw.decode("utf-8", errors="replace")
    else:
        text = _text(value)
    marker = text.find(":\n")
    if marker <= 0 or marker > 100:
        return None
    candidates = list(_SENDER_ID.finditer(text[:marker]))
    return candidates[-1].group(0) if candidates else None


def _decoded_text(value: object) -> tuple[str, bool]:
    raw = bytes(value) if isinstance(value, (bytes, bytearray, memoryview)) else None
    was_zstd = bool(raw is not None and raw.startswith(b"\x28\xb5\x2f\xfd"))
    if was_zstd:
        try:
            raw = zstandard.ZstdDecompressor().decompress(
                raw, max_output_size=16 * 1024 * 1024
            )
        except zstandard.ZstdError:
            return "", True
    if raw is None:
        return _text(value), False
    try:
        return raw.decode("utf-8"), was_zstd
    except UnicodeDecodeError:
        return raw.decode("gbk", errors="replace"), was_zstd


def _probe_shard(path: Path) -> dict:
    uri = path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    connection.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
    try:
        try:
            tables = [
                _text(row[0]) for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                ) if _MESSAGE_TABLE.fullmatch(_text(row[0]))
            ]
        except sqlite3.OperationalError as error:
            raise RuntimeError("TABLE_LIST_READ_FAILED") from error
        counts = Counter()
        if not tables:
            counts["message_tables"] = 0
            return {
                "counts": dict(counts), "origin_source_histogram": {},
                "earliest_timestamp": None, "latest_timestamp": None,
            }
        try:
            name_rows = [
                (int(row[0]), _text(row[1])) for row in connection.execute(
                    'SELECT rowid, "user_name" FROM "Name2Id"'
                ) if row[1]
            ]
        except sqlite3.OperationalError:
            name_rows = []
            counts["name2id_unavailable"] += 1
        id_to_name = dict(name_rows)
        hash_to_name = {
            hashlib.md5(name.encode("utf-8")).hexdigest(): name
            for _, name in name_rows
        }
        origins = Counter()
        earliest = None
        latest = None
        for table in tables:
            match = _MESSAGE_TABLE.fullmatch(table)
            assert match is not None
            conversation = hash_to_name.get(match.group(1).casefold())
            counts["message_tables"] += 1
            counts["mapped_tables" if conversation else "unmapped_tables"] += 1
            if not conversation:
                continue
            is_group = conversation.endswith("@chatroom")
            quoted = '"' + table.replace('"', '""') + '"'
            sender_candidates: dict[int, set[str]] = {}
            origin_one = Counter()
            all_sender_ids = set()
            for sender, origin, raw_content in connection.execute(
                "SELECT real_sender_id, origin_source, message_content FROM "
                + quoted + " WHERE real_sender_id IS NOT NULL "
                "AND real_sender_id != 0"
            ):
                try:
                    sender_id = int(sender)
                except (TypeError, ValueError, OverflowError):
                    continue
                all_sender_ids.add(sender_id)
                if origin == 1:
                    origin_one[sender_id] += 1
                prefixed = _prefix(raw_content)
                if prefixed:
                    sender_candidates.setdefault(sender_id, set()).add(prefixed)
            stable_senders = {
                sender: next(iter(values)) for sender, values in sender_candidates.items()
                if len(values) == 1
            }
            counts["sender_ids"] += len(all_sender_ids)
            counts["stable_prefixed_sender_ids"] += len(stable_senders)
            counts["ambiguous_prefixed_sender_ids"] += sum(
                len(values) > 1 for values in sender_candidates.values()
            )
            for sender_id, prefixed_name in stable_senders.items():
                mapped_name = id_to_name.get(sender_id)
                if mapped_name == prefixed_name:
                    counts["name2id_rsid_prefix_exact"] += 1
                elif mapped_name:
                    counts["name2id_rsid_prefix_mismatch"] += 1
                else:
                    counts["name2id_rsid_missing"] += 1
            own_sender_ids = set()
            if not is_group and len(all_sender_ids) == 2 and len(stable_senders) == 1:
                own_sender_ids = all_sender_ids - set(stable_senders)
                counts["direct_tables_two_party_resolved"] += 1
            elif origin_one:
                top = origin_one.most_common()
                if len(top) == 1 or top[0][1] > top[1][1]:
                    own_sender_ids.add(top[0][0])
                    counts["tables_origin_one_self_candidate"] += 1
            try:
                cursor = connection.execute(
                    "SELECT local_id, local_type, real_sender_id, create_time, "
                    "origin_source, message_content, compress_content FROM " + quoted +
                    " WHERE (local_type & 65535)=1 ORDER BY create_time, local_id"
                )
            except sqlite3.OperationalError as error:
                raise RuntimeError("TEXT_QUERY_FAILED") from error
            try:
                rows = iter(cursor)
                for (_local_id, _kind, _sender, timestamp, origin, content,
                     compress_content) in rows:
                    counts["text_rows"] += 1
                    origins[str(origin)] += 1
                    try:
                        numeric = int(timestamp)
                        if numeric > 100_000_000_000:
                            numeric //= 1000
                        if numeric > 0:
                            earliest = numeric if earliest is None else min(earliest, numeric)
                            latest = numeric if latest is None else max(latest, numeric)
                            counts["valid_timestamps"] += 1
                    except (TypeError, ValueError, OverflowError):
                        counts["invalid_timestamps"] += 1
                    body, message_was_zstd = _decoded_text(content)
                    compressed_body, compress_was_zstd = _decoded_text(compress_content)
                    counts["message_content_zstd"] += message_was_zstd
                    counts["compress_content_present"] += bool(compress_content)
                    counts["compress_content_zstd"] += compress_was_zstd
                    counts["compress_content_decoded_nonempty"] += bool(compressed_body)
                    if body and compressed_body:
                        counts[
                            "both_content_equal" if body == compressed_body
                            else "both_content_different"
                        ] += 1
                    prefixed_sender = _prefix(content)
                    counts["nonempty_text"] += bool(body)
                    counts["prefixed_text"] += prefixed_sender is not None
                    try:
                        sender_id = int(_sender)
                    except (TypeError, ValueError, OverflowError):
                        sender_id = 0
                    mapped_sender = id_to_name.get(sender_id)
                    if mapped_sender == conversation:
                        counts["text_rsid_maps_to_conversation"] += 1
                    elif mapped_sender:
                        counts["text_rsid_maps_to_other_name"] += 1
                    elif sender_id:
                        counts["text_rsid_not_in_name2id"] += 1
                    if prefixed_sender is not None:
                        counts["sender_resolved_by_prefix"] += 1
                        if mapped_sender and mapped_sender != prefixed_sender:
                            counts["prefix_name2id_conflict_rows"] += 1
                    elif mapped_sender:
                        counts["sender_resolved_by_name2id"] += 1
                    else:
                        counts["sender_unresolved_final"] += 1
                    if is_group:
                        counts["group_text"] += 1
                        if prefixed_sender is not None:
                            counts["group_prefixed"] += 1
                            counts["group_sender_resolved"] += 1
                        elif mapped_sender:
                            counts["group_sender_resolved_by_rsid"] += 1
                        elif origin == 1:
                            counts["group_unprefixed_origin_one"] += 1
                            counts["group_sender_resolved_as_self"] += 1
                        else:
                            counts["group_unresolved_sender"] += 1
                    else:
                        counts["direct_text"] += 1
                        if prefixed_sender is not None:
                            counts["direct_prefixed"] += 1
                            counts["direct_sender_resolved_as_other"] += 1
                        elif sender_id in stable_senders:
                            counts["direct_sender_resolved_as_other"] += 1
                        elif sender_id in own_sender_ids:
                            counts["direct_sender_resolved_as_self"] += 1
                        else:
                            counts["direct_unprefixed"] += 1
                            counts["direct_unresolved_sender"] += 1
                        if prefixed_sender is not None and origin == 1:
                            counts["direct_prefix_origin_one_conflict"] += 1
            except sqlite3.OperationalError as error:
                raise RuntimeError("TEXT_ROWS_READ_FAILED") from error
        return {
            "counts": dict(counts),
            "origin_source_histogram": dict(origins),
            "earliest_timestamp": earliest,
            "latest_timestamp": latest,
        }
    finally:
        connection.close()


def main() -> int:
    source = WindowsReadableRegionSource()
    discovery = _current_discovery(source)
    material = None
    totals = Counter()
    origins = Counter()
    earliest = None
    latest = None
    try:
        material = provider_for(
            discovery.version, region_source=source
        ).collect(discovery, Event())
        expected = len(tuple(discovery.db_storage.rglob("*.db")))
        if material.outcome.value != "ready" or len(material.by_relative_path) != expected:
            print("SEMANTICS_ACCESS_NOT_COMPLETE", flush=True)
            return 2
        print("SEMANTICS_ACCESS_VERIFIED=" + str(expected), flush=True)
        snapshot = SnapshotService().create(discovery, SNAPSHOT_ROOT, Event())
        databases = sorted(
            path for path in snapshot.files
            if path.suffix.casefold() == ".db"
            and path.relative_to(snapshot.root).as_posix().startswith("message/")
        )
        for index, encrypted in enumerate(databases, start=1):
            relative = encrypted.relative_to(snapshot.root).as_posix()
            secret = material.by_relative_path.get("db_storage/" + relative)
            if secret is None:
                raise RuntimeError("ROLE_KEY_MISSING")
            decoded = encrypted.parent / ".decoded" / encrypted.name
            try:
                with secret:
                    key = secret.reveal()
                    try:
                        decode_database(
                            encrypted, decoded, key,
                            Wechat411365Adapter.parameters, Event(),
                        )
                    finally:
                        del key
                result = _probe_shard(decoded)
                totals.update(result["counts"])
                lowered_name = encrypted.name.casefold()
                if re.fullmatch(r"message_\d+\.db", lowered_name):
                    family = "message_shard"
                elif re.fullmatch(r"biz_message_\d+\.db", lowered_name):
                    family = "biz_message_shard"
                else:
                    family = "message_auxiliary"
                totals[family + "_databases"] += 1
                totals[family + "_tables"] += result["counts"].get(
                    "message_tables", 0
                )
                totals[family + "_text_rows"] += result["counts"].get(
                    "text_rows", 0
                )
                origins.update(result["origin_source_histogram"])
                low, high = result["earliest_timestamp"], result["latest_timestamp"]
                if low is not None:
                    earliest = low if earliest is None else min(earliest, low)
                if high is not None:
                    latest = high if latest is None else max(latest, high)
                print("SEMANTICS_SHARD_VERIFIED=" + str(index), flush=True)
            finally:
                decoded.unlink(missing_ok=True)
        evidence = {
            "application_version": TARGET_VERSION,
            "message_database_count": len(databases),
            "counts": dict(sorted(totals.items())),
            "origin_source_histogram": dict(sorted(origins.items())),
            "earliest_timestamp": earliest,
            "latest_timestamp": latest,
        }
        destination = VALIDATION_ROOT / "message-semantics-411365.json"
        destination.write_text(
            json.dumps(evidence, sort_keys=True, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        print("SEMANTICS_READY", flush=True)
        return 0
    except Exception as error:
        print("SEMANTICS_ERROR=" + type(error).__name__, flush=True)
        public_code = str(getattr(error, "code", "UNKNOWN"))
        if isinstance(error, RuntimeError) and str(error).endswith("_FAILED"):
            public_code = str(error)
        print("SEMANTICS_CODE=" + public_code, flush=True)
        return 3
    finally:
        if material is not None:
            material.clear()


if __name__ == "__main__":
    raise SystemExit(main())
