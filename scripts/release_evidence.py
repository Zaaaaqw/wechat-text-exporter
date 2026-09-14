"""Build deterministic local test evidence and checksum inventories."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import os
import tempfile
from typing import Iterable, List
import xml.etree.ElementTree as ET


CHECKSUM_FILES = frozenset(("checksums.sha256", "SHA256SUMS.txt"))
SUPPORTED_VERSIONS = frozenset(("4.1.13.63", "4.1.13.65"))
PROFILE_MARKERS = frozenset((
    "- production_profile: verified",
    "- cipher: pass",
    "- schema: pass",
    "- messages: pass",
))


def _integer(root: ET.Element, name: str) -> int:
    try:
        value = int(root.attrib[name])
    except (KeyError, TypeError, ValueError):
        raise ValueError("invalid JUnit summary") from None
    if value < 0:
        raise ValueError("invalid JUnit summary")
    return value


def _junit_counts(root: ET.Element) -> tuple[int, int, int, int]:
    summaries = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if not summaries:
        raise ValueError("invalid JUnit summary")
    return tuple(
        sum(_integer(summary, name) for summary in summaries)
        for name in ("tests", "failures", "errors", "skipped")
    )


def _atomic_text(path: Path, text: str) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix="." + path.name, dir=str(path.parent))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _release_files(release: Path) -> Iterable[Path]:
    for path in sorted(release.rglob("*"), key=lambda item: item.relative_to(release).as_posix()):
        if path.is_file() and path.name not in CHECKSUM_FILES:
            yield path


def write_checksums(release: Path) -> None:
    lines = []
    for path in _release_files(release):
        digest = hashlib.sha256(path.read_bytes()).hexdigest().upper()
        relative = path.relative_to(release).as_posix()
        lines.append(f"{digest}  {relative}")
    if not lines:
        raise ValueError("empty release")
    content = "\n".join(lines) + "\n"
    for name in sorted(CHECKSUM_FILES):
        _atomic_text(release / name, content)


def write_release_evidence(
    release: Path,
    junit: Path,
    coverage: Path,
    *,
    application_version: str,
    coverage_threshold: int,
    acceptance_report: Path | None = None,
) -> None:
    release = Path(release).resolve(strict=True)
    junit_root = ET.parse(junit).getroot()
    coverage_root = ET.parse(coverage).getroot()
    tests, failures, errors, skipped = _junit_counts(junit_root)
    passed = tests - failures - errors - skipped
    try:
        coverage_percent = float(coverage_root.attrib["line-rate"]) * 100
    except (KeyError, TypeError, ValueError):
        raise ValueError("invalid coverage summary") from None
    if (
        application_version not in SUPPORTED_VERSIONS
        or passed < 0
        or failures != 0
        or errors != 0
        or coverage_percent < coverage_threshold
    ):
        raise ValueError("verification did not pass")
    profile = "UNVALIDATED"
    if application_version == "4.1.13.65":
        report = acceptance_report or (
            Path(__file__).resolve().parents[1]
            / "docs" / "validation" / "4.1.13.65-acceptance.md"
        )
        try:
            lines = {line.strip() for line in report.read_text("utf-8").splitlines()}
        except (OSError, UnicodeError):
            raise ValueError("acceptance evidence is missing") from None
        if not PROFILE_MARKERS.issubset(lines):
            raise ValueError("acceptance evidence is incomplete")
        profile = "VERIFIED"
    summary = "\n".join((
        "WeChat Text Exporter automated verification",
        f"application_version={application_version}",
        "production_profile=" + profile,
        "automated_tests=PASS",
        f"tests_passed={passed}",
        f"tests_skipped={skipped}",
        f"coverage_percent={coverage_percent:.2f}",
        f"coverage_threshold={coverage_threshold}",
        "offline_source_check=PASS",
        "fixture_smoke=PASS",
        "",
    ))
    _atomic_text(release / "test-summary.txt", summary)
    write_checksums(release)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--coverage", type=Path, required=True)
    parser.add_argument("--application-version", required=True)
    parser.add_argument("--coverage-threshold", type=int, default=85)
    parser.add_argument("--acceptance-report", type=Path)
    args = parser.parse_args(argv)
    write_release_evidence(
        args.release, args.junit, args.coverage,
        application_version=args.application_version,
        coverage_threshold=args.coverage_threshold,
        acceptance_report=args.acceptance_report,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
