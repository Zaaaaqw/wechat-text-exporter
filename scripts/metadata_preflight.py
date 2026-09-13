"""Emit aggregate schema evidence without selecting or reading message rows."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
from pathlib import Path
import sqlite3
import sys
from typing import Dict, Iterable, List, Tuple


VERSIONS = frozenset(("4.1.13.63", "4.1.13.65"))
ROLES = ("contacts", "group_members", "messages")
CHECKS = ("discovery", "access", "cipher", "schema")
STATUSES = ("pass", "fail")


class EvidenceError(ValueError):
    """Input cannot produce privacy-bounded metadata evidence."""


def _assignment(value: str, allowed: Iterable[str], kind: str) -> Tuple[str, str]:
    name, separator, assigned = value.partition("=")
    if separator != "=" or name not in allowed or not assigned:
        raise EvidenceError("INVALID_" + kind.upper())
    return name, assigned


def _readonly_connection(path: Path) -> sqlite3.Connection:
    absolute = path.resolve(strict=True)
    uri = absolute.as_uri() + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def schema_fingerprint(path: Path) -> str:
    """Hash schema structure only; no application table row is selected."""

    with _readonly_connection(path) as connection:
        rows = connection.execute(
            "SELECT type, name, tbl_name, COALESCE(sql, '') "
            "FROM sqlite_master ORDER BY type, name, tbl_name, sql"
        ).fetchall()
    canonical = json.dumps(rows, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def collect(
    application_version: str,
    os_version: str,
    databases: Iterable[str],
    checks: Iterable[str],
) -> dict:
    if application_version not in VERSIONS:
        raise EvidenceError("UNSUPPORTED_VERSION")
    if not isinstance(os_version, str) or not os_version.strip() or len(os_version) > 256:
        raise EvidenceError("INVALID_OS_VERSION")

    role_fingerprints: Dict[str, List[str]] = {role: [] for role in ROLES}
    for assignment in databases:
        role, raw_path = _assignment(assignment, ROLES, "role")
        try:
            fingerprint = schema_fingerprint(Path(raw_path))
        except (OSError, sqlite3.Error):
            raise EvidenceError("SCHEMA_READ_FAILED") from None
        role_fingerprints[role].append(fingerprint)

    check_results: Dict[str, str] = {}
    for assignment in checks:
        name, status = _assignment(assignment, CHECKS, "check")
        if status not in STATUSES or name in check_results:
            raise EvidenceError("INVALID_CHECK")
        check_results[name] = status.upper()

    return {
        "os_version": os_version.strip(),
        "application_version": application_version,
        "role_counts": {
            role: len(role_fingerprints[role]) for role in ROLES
        },
        "schema_fingerprints": {
            role: sorted(role_fingerprints[role]) for role in ROLES
        },
        "checks": {name: check_results.get(name, "NOT_RUN") for name in CHECKS},
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--application-version", required=True)
    parser.add_argument(
        "--os-version",
        default=" ".join(filter(None, (platform.system(), platform.release(), platform.version()))),
    )
    parser.add_argument("--database", action="append", default=[])
    parser.add_argument("--check", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        evidence = collect(
            args.application_version, args.os_version, args.database, args.check
        )
    except EvidenceError as error:
        print(str(error), file=sys.stderr)
        return 2
    json.dump(evidence, sys.stdout, ensure_ascii=True, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
