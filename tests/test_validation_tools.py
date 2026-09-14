"""Task 16 validation evidence remains aggregate-only and reproducible."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT = ROOT / "scripts" / "metadata_preflight.py"
EVIDENCE = ROOT / "scripts" / "release_evidence.py"
ACCEPTANCE = ROOT / "docs" / "validation" / "4.1.13.63-acceptance.md"
ACCEPTANCE_65 = ROOT / "docs" / "validation" / "4.1.13.65-acceptance.md"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_acceptance_template_is_unclaimed_and_aggregate_only() -> None:
    text = ACCEPTANCE.read_text("utf-8")
    assert "<PASS|FAIL>" in text
    assert "- production_profile: verified" not in text
    assert "- cipher: pass" not in text
    assert "- schema: pass" not in text
    assert "- messages: pass" not in text
    for required in (
        "os_version", "application_version", "role_counts",
        "schema_fingerprints", "single_chat_count", "group_chat_count",
        "text_message_count", "earliest_timestamp", "latest_timestamp",
        "successful_shards", "failed_shards", "format_parity",
        "source_hash_equality",
    ):
        assert required in text
    for forbidden in (
        "account_id", "account_root", "database_path", "contact_name",
        "message_body", "access_material", "raw_key",
    ):
        assert forbidden not in text.casefold()


def test_411365_acceptance_records_full_verified_production_evidence() -> None:
    text = ACCEPTANCE_65.read_text("utf-8")
    assert "31 of 31 database first pages authenticated" in text
    assert "- production_profile: verified" in text
    assert "- cipher: pass" in text
    assert "- schema: pass" in text
    assert "- snapshot: `PASS" in text
    assert "unresolved senders: `0`" in text
    assert "- messages: pass" in text
    assert "- text_message_count: `309595`" in text
    assert "- successful_shards: `12`" in text
    assert "- failed_shards: `0`" in text
    assert "- delivery_manifest_verification: `PASS`" in text
    for forbidden in ("account_id", "account_root", "message_body", "raw_key"):
        assert forbidden not in text.casefold()


def test_411365_metadata_and_release_version_are_accepted(tmp_path: Path) -> None:
    preflight = _load(PREFLIGHT, "metadata_preflight_411365")
    metadata = preflight.collect("4.1.13.65", "Windows fixture", (), ())
    assert metadata["application_version"] == "4.1.13.65"

    release = tmp_path / "release"
    release.mkdir()
    (release / "app.exe").write_bytes(b"fixture executable")
    junit = tmp_path / "junit.xml"
    junit.write_text('<testsuite tests="1" failures="0" errors="0" skipped="0"/>')
    coverage = tmp_path / "coverage.xml"
    coverage.write_text('<coverage line-rate="0.9"/>')
    evidence = _load(EVIDENCE, "release_evidence_411365")
    evidence.write_release_evidence(
        release, junit, coverage, application_version="4.1.13.65",
        coverage_threshold=85,
    )
    assert "application_version=4.1.13.65" in (
        release / "test-summary.txt"
    ).read_text("utf-8")
    assert "production_profile=VERIFIED" in (
        release / "test-summary.txt"
    ).read_text("utf-8")


def test_metadata_preflight_reads_only_schema_and_never_emits_path(tmp_path: Path) -> None:
    database = tmp_path / "private-account-name.db"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE messages(id INTEGER, body TEXT)")
        connection.execute("INSERT INTO messages VALUES(1, 'private message body')")

    result = subprocess.run(
        [
            sys.executable, str(PREFLIGHT),
            "--application-version", "4.1.13.63",
            "--os-version", "Windows fixture",
            "--database", f"messages={database}",
            "--check", "discovery=pass",
            "--check", "access=pass",
            "--check", "cipher=pass",
            "--check", "schema=pass",
        ],
        text=True, capture_output=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["os_version"] == "Windows fixture"
    assert payload["application_version"] == "4.1.13.63"
    assert payload["role_counts"] == {
        "contacts": 0, "group_members": 0, "messages": 1,
    }
    fingerprint = payload["schema_fingerprints"]["messages"][0]
    assert len(fingerprint) == 64 and int(fingerprint, 16) >= 0
    serialized = json.dumps(payload)
    assert str(database) not in serialized
    assert database.name not in serialized
    assert "private message body" not in serialized


def test_metadata_preflight_rejects_unknown_version_role_and_status(tmp_path: Path) -> None:
    database = tmp_path / "fixture.db"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE fixture(id INTEGER)")
    for extra in (
        ("--application-version", "4.1.13.62", "--database", f"messages={database}"),
        ("--application-version", "4.1.13.63", "--database", f"other={database}"),
        ("--application-version", "4.1.13.63", "--database", f"messages={database}",
         "--check", "schema=maybe"),
    ):
        result = subprocess.run(
            [sys.executable, str(PREFLIGHT), *extra],
            text=True, capture_output=True, check=False,
        )
        assert result.returncode != 0
        assert str(database) not in result.stdout + result.stderr


def test_release_evidence_writes_summary_and_matching_checksum_aliases(tmp_path: Path) -> None:
    release = tmp_path / "release"
    release.mkdir()
    (release / "app.exe").write_bytes(b"fixture executable")
    junit = tmp_path / "junit.xml"
    junit.write_text(
        '<testsuites><testsuite tests="12" failures="0" errors="0" skipped="1"/>'
        '</testsuites>',
        encoding="utf-8",
    )
    coverage = tmp_path / "coverage.xml"
    coverage.write_text('<coverage line-rate="0.9123"/>', encoding="utf-8")

    module = _load(EVIDENCE, "release_evidence_fixture")
    module.write_release_evidence(
        release, junit, coverage, application_version="4.1.13.63",
        coverage_threshold=85,
    )

    summary = (release / "test-summary.txt").read_text("utf-8")
    assert "production_profile=UNVALIDATED" in summary
    assert "tests_passed=11" in summary
    assert "tests_skipped=1" in summary
    assert "coverage_percent=91.23" in summary
    assert "offline_source_check=PASS" in summary
    assert "fixture_smoke=PASS" in summary
    primary = (release / "checksums.sha256").read_text("utf-8")
    alias = (release / "SHA256SUMS.txt").read_text("utf-8")
    assert primary == alias
    assert "checksums.sha256" not in primary
    assert "SHA256SUMS.txt" not in primary
    expected = hashlib.sha256((release / "test-summary.txt").read_bytes()).hexdigest().upper()
    assert f"{expected}  test-summary.txt" in primary


def test_release_evidence_fails_for_unsuccessful_or_low_coverage(tmp_path: Path) -> None:
    release = tmp_path / "release"
    release.mkdir()
    (release / "app.exe").write_bytes(b"fixture")
    module = _load(EVIDENCE, "release_evidence_failure_fixture")
    for failures, rate in ((1, 0.99), (0, 0.84)):
        junit = tmp_path / f"junit-{failures}.xml"
        junit.write_text(
            f'<testsuites><testsuite tests="2" failures="{failures}" errors="0" '
            'skipped="0"/></testsuites>',
            encoding="utf-8",
        )
        coverage = tmp_path / f"coverage-{rate}.xml"
        coverage.write_text(f'<coverage line-rate="{rate}"/>', encoding="utf-8")
        try:
            module.write_release_evidence(
                release, junit, coverage, application_version="4.1.13.63",
                coverage_threshold=85,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("invalid verification evidence was accepted")


def test_411365_release_evidence_requires_profile_markers(tmp_path: Path) -> None:
    release = tmp_path / "release"
    release.mkdir()
    (release / "app.exe").write_bytes(b"fixture")
    junit = tmp_path / "junit.xml"
    junit.write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0"/>',
        encoding="utf-8",
    )
    coverage = tmp_path / "coverage.xml"
    coverage.write_text('<coverage line-rate="0.9"/>', encoding="utf-8")
    incomplete = tmp_path / "acceptance.md"
    incomplete.write_text("- production_profile: verified\n", encoding="utf-8")
    module = _load(EVIDENCE, "release_evidence_profile_gate")

    with pytest.raises(ValueError, match="acceptance evidence is incomplete"):
        module.write_release_evidence(
            release,
            junit,
            coverage,
            application_version="4.1.13.65",
            coverage_threshold=85,
            acceptance_report=incomplete,
        )


def test_build_invokes_evidence_after_checks_and_verifies_release() -> None:
    script = (ROOT / "scripts" / "build.ps1").read_text("utf-8")
    assert "--junitxml" in script
    assert "--cov-report=xml:" in script
    assert "metadata_preflight.py" not in script
    assert "release_evidence.py" in script
    assert "checksums.sha256" in script
    assert script.index("check_no_network.py") < script.index("release_evidence.py")
    assert script.index("release_evidence.py") < script.index("Assert-ReleaseHashes $release")
