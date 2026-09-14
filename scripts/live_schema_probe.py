"""One-shot, metadata-only probe for the approved current-account fixture.

No key, account identifier, path, contact, or message row is emitted.
This script is deliberately outside the production package.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from threading import Event
import hashlib
import json
import os
import re
import sqlite3
import time

from wtx.access import provider_for
from wtx.access_windows import WindowsReadableRegionSource
from wtx.discovery import DiscoveryResult
from wtx.discovery_sources import validate_account_root
from wtx.discovery_windows import WindowsProcessSource
from wtx.snapshot import SnapshotService
from wtx.sqlcipher import Wechat411365Adapter, decode_database


TARGET_VERSION = "4.1.13.65"
VALIDATION_ROOT = Path(r"D:\WeChatTextExporter-Validation")
SNAPSHOT_ROOT = VALIDATION_ROOT / "snapshot-411365"
MAX_WAIT_SECONDS = 600


def _running() -> tuple:
    return WindowsProcessSource().running_wechat()


def _current_discovery(source: WindowsReadableRegionSource) -> DiscoveryResult:
    processes = _running()
    roots = sorted(
        (path for path in Path(r"D:\xwechat_files").iterdir()
         if path.is_dir() and validate_account_root(path)),
        key=lambda path: path.name.casefold(),
    )
    if len(roots) != 2 or not processes or any(
        item.version != TARGET_VERSION for item in processes
    ):
        raise RuntimeError("SETUP_MISMATCH")
    # The second structurally valid root was bound to the active account in the
    # preceding read-only process-memory preflight. Key/page authentication is
    # repeated below; no candidate root is silently substituted.
    root = roots[1].resolve(strict=True)
    representative = processes[0]
    proposal = DiscoveryResult(
        representative.executable, representative.version, representative.pid,
        root.name, root, root / "db_storage",
    )
    preferred = source.candidate_pids(proposal)[0]
    selected = next(item for item in processes if item.pid == preferred)
    return DiscoveryResult(
        selected.executable, selected.version, selected.pid,
        root.name, root, root / "db_storage",
    )


def _wait_for_exit() -> None:
    deadline = time.monotonic() + MAX_WAIT_SECONDS
    while _running():
        if time.monotonic() >= deadline:
            raise RuntimeError("EXIT_WAIT_TIMEOUT")
        time.sleep(1)


def _shape(path: Path) -> dict:
    uri = path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    connection.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        profiles = defaultdict(set)
        unreadable_tables = 0
        for (name,) in tables:
            if re.fullmatch(r"Msg_[0-9A-Fa-f]+", name):
                category = "Msg_<hash>"
            elif name.casefold() in {"contact", "chatroom", "name2id"}:
                category = name.casefold()
            else:
                category = "other"
            try:
                columns = tuple(
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(\"" + name.replace('"', '""') + "\")"
                    )
                )
            except sqlite3.OperationalError:
                unreadable_tables += 1
                continue
            if {"room_id", "member_id"}.issubset(set(columns)):
                category = "group_member"
            profiles[category].add(columns)
        result = {
            category: [list(columns) for columns in sorted(shapes)]
            for category, shapes in sorted(profiles.items())
        }
        result["metadata_unreadable_table_count"] = unreadable_tables
        return result
    finally:
        connection.close()


def _schema_fingerprint(path: Path) -> str:
    uri = path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    with sqlite3.connect(uri, uri=True) as connection:
        connection.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
        rows = connection.execute(
            "SELECT type, name, tbl_name, COALESCE(sql, '') "
            "FROM sqlite_master ORDER BY type, name, tbl_name, sql"
        ).fetchall()
    canonical = json.dumps(rows, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def main() -> int:
    source = WindowsReadableRegionSource()
    discovery = _current_discovery(source)
    material = None
    try:
        # Use the exact 4.1.13.65 adapter. Its page check must authenticate
        # every database before a snapshot may be created.
        material = provider_for(
            discovery.version, region_source=source
        ).collect(discovery, Event())
        expected = len(tuple(discovery.db_storage.rglob("*.db")))
        verified = len(material.by_relative_path)
        print("ACCESS_VERIFIED=" + str(verified), flush=True)
        print("DATABASES_ON_DISK=" + str(expected), flush=True)
        print("ACCESS_OUTCOME=" + material.outcome.value.upper(), flush=True)
        print("ACCESS_DIAGNOSTICS=" + ",".join(sorted({
            item.code for item in material.diagnostics
        })), flush=True)
        if material.outcome.value != "ready" or verified != expected:
            print("ACCESS_NOT_COMPLETE", flush=True)
            return 2
        if (SNAPSHOT_ROOT / "snapshot.json").is_file():
            snapshot = SnapshotService().create(
                discovery, SNAPSHOT_ROOT, Event()
            )
            print("EXISTING_SNAPSHOT_REUSED", flush=True)
        else:
            print("ACCESS_READY_CLOSE_WECHAT", flush=True)
            _wait_for_exit()
            print("WECHAT_EXIT_CONFIRMED", flush=True)
            snapshot = SnapshotService().create(
                discovery, SNAPSHOT_ROOT, Event()
            )
        print("SNAPSHOT_FILES=" + str(len(snapshot.files)), flush=True)
        database_names = sorted(
            path.relative_to(snapshot.root).as_posix()
            for path in snapshot.files if path.suffix.casefold() == ".db"
        )
        selected = {}
        for role in ("contact", "message"):
            candidates = [name for name in database_names if name.startswith(role + "/")]
            if not candidates:
                raise RuntimeError("ROLE_DATABASE_MISSING")
            selected[role] = candidates
        metadata = {
            "application_version": TARGET_VERSION,
            "schema_source": "authenticated snapshot with SQLite-valid WAL prefix",
            "roles": {},
        }
        for role, relatives in selected.items():
            fingerprints = []
            profiles = []
            print("DECODE_ATTEMPT=" + role, flush=True)
            for database_index, relative in enumerate(relatives, start=1):
                encrypted = snapshot.root / relative
                decoded = encrypted.parent / ".decoded" / encrypted.name
                key_name = "db_storage/" + relative
                secret = material.by_relative_path.get(key_name)
                if secret is None:
                    raise RuntimeError("ROLE_KEY_MISSING")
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
                    print(
                        "DECODED_DATABASE=" + role + ":" + str(database_index),
                        flush=True,
                    )
                    fingerprints.append(_schema_fingerprint(decoded))
                    print(
                        "FINGERPRINTED_DATABASE=" + role + ":" + str(database_index),
                        flush=True,
                    )
                    profiles.append(_shape(decoded))
                finally:
                    decoded.unlink(missing_ok=True)
            unique_profiles = {
                json.dumps(profile, sort_keys=True): profile for profile in profiles
            }
            metadata["roles"][role] = {
                "database_count": len(relatives),
                "schema_fingerprints": sorted(fingerprints),
                "schema_profiles": [
                    unique_profiles[key] for key in sorted(unique_profiles)
                ],
            }
            print("DECODED_ROLE=" + role + ":" + str(len(relatives)), flush=True)
        VALIDATION_ROOT.mkdir(parents=True, exist_ok=True)
        evidence = VALIDATION_ROOT / "schema-shapes-411365.json"
        evidence.write_text(
            json.dumps(metadata, sort_keys=True, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        print("SCHEMA_SHAPES_READY", flush=True)
        return 0
    except Exception as error:
        print("PROBE_ERROR=" + type(error).__name__, flush=True)
        print("PROBE_CODE=" + str(getattr(error, "code", "UNKNOWN")), flush=True)
        print("PROBE_DETAIL=" + str(getattr(error, "detail", "")), flush=True)
        print(
            "PROBE_SQLITE_CODE=" + str(getattr(error, "sqlite_errorname", "")),
            flush=True,
        )
        return 3
    finally:
        if material is not None:
            material.clear()


if __name__ == "__main__":
    raise SystemExit(main())
