"""One-shot, metadata-only probe for the approved current-account fixture.

No key, account identifier, path, contact, or message row is emitted.
This script is deliberately outside the production package.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from threading import Event
import json
import os
import re
import sqlite3
import time

from wtx.access import Wechat411363AccessProvider, _sqlcipher_first_page_verifier
from wtx.access_windows import WindowsReadableRegionSource
from wtx.discovery import DiscoveryResult
from wtx.discovery_sources import validate_account_root
from wtx.discovery_windows import WindowsProcessSource
from wtx.snapshot import SnapshotService
from wtx.sqlcipher import Wechat411363Adapter, decode_database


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
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        profiles = defaultdict(set)
        for (name,) in tables:
            if re.fullmatch(r"Msg_[0-9A-Fa-f]+", name):
                category = "Msg_<hash>"
            elif name.casefold() in {"contact", "chatroom", "name2id"}:
                category = name.casefold()
            else:
                category = "other"
            columns = tuple(
                row[1] for row in connection.execute(
                    "PRAGMA table_info(\"" + name.replace('"', '""') + "\")"
                )
            )
            profiles[category].add(columns)
        return {
            category: [list(columns) for columns in sorted(shapes)]
            for category, shapes in sorted(profiles.items())
        }
    finally:
        connection.close()


def main() -> int:
    source = WindowsReadableRegionSource()
    discovery = _current_discovery(source)
    process = source.open_process(discovery.pid, 0x0010 | 0x0400)
    material = None
    try:
        # Diagnostic use of the observed 4.1.13.63 WCDB memory layout; this
        # does not change the production version gate or assert schema support.
        material = Wechat411363AccessProvider(
            source, _sqlcipher_first_page_verifier
        )._collect_process(discovery, Event(), process)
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
        print("ACCESS_READY_CLOSE_WECHAT", flush=True)
        process.close()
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
        selected = []
        for role in ("contact", "message"):
            candidates = [name for name in database_names if name.startswith(role + "/")]
            if not candidates:
                raise RuntimeError("ROLE_DATABASE_MISSING")
            selected.append((role, candidates[0]))
        metadata = {"application_version": TARGET_VERSION, "roles": {}}
        for role, relative in selected:
            encrypted = snapshot.root / relative
            decoded = encrypted.parent / ".decoded" / encrypted.name
            key_name = "db_storage/" + relative
            secret = material.by_relative_path.get(key_name)
            if secret is None:
                raise RuntimeError("ROLE_KEY_MISSING")
            with secret:
                key = secret.reveal()
                try:
                    decode_database(
                        encrypted, decoded, key,
                        Wechat411363Adapter.parameters, Event(),
                    )
                finally:
                    del key
            metadata["roles"][role] = _shape(decoded)
            print("DECODED_ROLE=" + role, flush=True)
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
        return 3
    finally:
        if material is not None:
            material.clear()
        process.close()


if __name__ == "__main__":
    raise SystemExit(main())
