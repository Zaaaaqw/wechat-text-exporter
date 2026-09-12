from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path

import pytest

from wtx.domain import ConversationType, MessageRecord
from wtx.export_csv import export_csv
from wtx.export_html import export_html
from wtx.export_json import export_json
from wtx.manifest import (
    ExportResult,
    ExportSummary,
    ManifestError,
    build_manifest,
    verify_delivery,
    write_manifest_atomic,
)
from wtx.snapshot import SnapshotResult
import wtx.manifest as manifest_module
import wtx.manifest_files as manifest_files_module
from wtx.manifest_html import CHUNK_BYTES, html_archive_chunks


TZ8 = timezone(timedelta(hours=8))


class Index:
    def __init__(self, rows: list[MessageRecord]) -> None:
        self.rows = rows

    def iter_messages(self):
        return iter(self.rows)


def record(
    message_id: str,
    content: str,
    *,
    kind: ConversationType = ConversationType.DIRECT,
    conversation_id: str = "private-conversation",
    sender_id: str = "private-sender",
    minute: int = 0,
) -> MessageRecord:
    return MessageRecord(
        conversation_id=conversation_id,
        conversation_name="private conversation name",
        conversation_type=kind,
        sender_id=sender_id,
        sender_name="private sender name",
        sent_at=datetime(2026, 1, 2, 3, minute, tzinfo=TZ8),
        content=content,
        message_id=message_id,
    )


def delivery(tmp_path: Path) -> tuple[SnapshotResult, ExportResult, ExportSummary]:
    snapshot_root = tmp_path / "snapshot"
    (snapshot_root / "nested").mkdir(parents=True)
    first = snapshot_root / "contact.db"
    second = snapshot_root / "nested" / "message.db"
    first.write_bytes(b"contact snapshot")
    second.write_bytes(b"message snapshot")
    source_hashes = {
        "contact.db": hashlib.sha256(first.read_bytes()).hexdigest(),
        "nested/message.db": hashlib.sha256(second.read_bytes()).hexdigest(),
    }
    snapshot = SnapshotResult(snapshot_root, (first, second), source_hashes)

    rows = [
        record("", "=private formula body"),
        record(
            "private-message-id",
            "private body two",
            kind=ConversationType.GROUP,
            conversation_id="private-group",
            sender_id="private-member",
            minute=1,
        ),
    ]
    output = tmp_path / "delivery"
    metadata = {
        "application_version": "4.1.13.63",
        "adapter_version": "wechat-4.1.13.63-v1",
    }
    exports = ExportResult(
        csv_path=export_csv(Index(rows), output),
        json_path=export_json(Index(rows), output, metadata),
        html_path=export_html(Index(rows), output, metadata),
    )
    summary = ExportSummary(
        application_version="4.1.13.63",
        adapter_version="wechat-4.1.13.63-v1",
        single_conversation_count=1,
        group_conversation_count=1,
        total_message_count=2,
        earliest=datetime(2026, 1, 2, 3, 0, tzinfo=TZ8),
        latest=datetime(2026, 1, 2, 3, 1, tzinfo=TZ8),
    )
    return snapshot, exports, summary


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def test_build_manifest_has_all_hashes_stats_parity_and_no_private_values(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)

    manifest = build_manifest(snapshot, exports, summary)

    assert tuple(manifest) == (
        "manifest_version",
        "application_version",
        "adapter_version",
        "summary",
        "sources",
        "exports",
        "parity",
    )
    assert tuple(manifest["sources"]) == ("contact.db", "nested/message.db")
    assert tuple(manifest["exports"]) == (
        "messages.csv",
        "messages.html",
        "messages.json",
    )
    for name, entry in manifest["sources"].items():
        assert entry["sha256"] == sha256(snapshot.root / Path(name))
    for name, entry in manifest["exports"].items():
        assert entry["sha256"] == sha256(exports.root / name)
    assert manifest["summary"] == {
        "single_conversation_count": 1,
        "group_conversation_count": 1,
        "total_message_count": 2,
        "earliest": "2026-01-02T03:00:00.000000+08:00",
        "latest": "2026-01-02T03:01:00.000000+08:00",
    }
    assert manifest["parity"]["record_count"] == 2
    assert len(manifest["parity"]["ordered_sha256"]) == 64
    assert len(manifest["parity"]["multiset_sha256"]) == 64

    public = json.dumps(manifest, ensure_ascii=False)
    for private in (
        "private body",
        "private formula",
        "private-message-id",
        "private-sender",
        "private-member",
        "private-conversation",
        "private-group",
        "access material",
        str(snapshot.root),
    ):
        assert private not in public


@pytest.mark.parametrize(
    "change",
    [
        {"single_conversation_count": 0},
        {"group_conversation_count": 0},
        {"total_message_count": 3},
        {"earliest": datetime(2026, 1, 2, 3, 0, 30, tzinfo=TZ8)},
        {"latest": datetime(2026, 1, 2, 3, 0, 30, tzinfo=TZ8)},
        {"application_version": "wrong"},
        {"adapter_version": "wrong"},
    ],
)
def test_build_cross_checks_summary_and_embedded_metadata(
    tmp_path: Path, change: dict[str, object]
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    with pytest.raises(ManifestError, match="manifest inputs disagree"):
        build_manifest(snapshot, exports, replace(summary, **change))


def test_source_hash_mismatch_is_rejected(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    wrong = SnapshotResult(snapshot.root, snapshot.files, {"contact.db": "0" * 64,
        "nested/message.db": snapshot.source_hashes["nested/message.db"]})
    with pytest.raises(ManifestError, match="snapshot hash mismatch"):
        build_manifest(wrong, exports, summary)


def test_atomic_deterministic_write_and_failed_write_preserves_old_manifest(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    destination = exports.root / "manifest.json"
    assert write_manifest_atomic(manifest, destination) == destination
    first = destination.read_bytes()
    assert first.endswith(b"\n")
    assert write_manifest_atomic(manifest, destination).read_bytes() == first

    with pytest.raises(ManifestError, match="manifest write failed"):
        write_manifest_atomic({"bad": object()}, destination)
    assert destination.read_bytes() == first
    assert not (destination.parent / "manifest.json.partial").exists()


def test_verification_detects_exact_modified_file_and_preserves_all_outputs(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    assert verify_delivery(manifest_path, snapshot_root=snapshot.root).ok
    before = {path.name: path.read_bytes() for path in exports.paths}

    exports.csv_path.write_bytes(before["messages.csv"] + b"x")
    result = verify_delivery(manifest_path)

    assert not result.ok
    assert result.mismatched_files == ("messages.csv",)
    assert exports.csv_path.read_bytes() == before["messages.csv"] + b"x"
    assert exports.json_path.read_bytes() == before["messages.json"]
    assert exports.html_path.read_bytes() == before["messages.html"]


def test_independent_verification_can_rehash_snapshot_without_storing_its_root(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    assert verify_delivery(manifest_path, snapshot_root=snapshot.root).ok
    original = snapshot.root.joinpath("nested", "message.db").read_bytes()
    snapshot.root.joinpath("nested", "message.db").write_bytes(original + b"changed")

    result = verify_delivery(manifest_path, snapshot_root=snapshot.root)

    assert result.mismatched_files == ("nested/message.db",)
    assert result.diagnostics == ("integrity or parity mismatch",)
    assert str(snapshot.root) not in manifest_path.read_text("utf-8")


def test_manifest_version_must_be_an_integer_not_boolean(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    manifest["manifest_version"] = True
    with pytest.raises(ManifestError, match="manifest write failed"):
        write_manifest_atomic(manifest, exports.root / "manifest.json")


def test_snapshot_root_required_for_complete_verification(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )

    result = verify_delivery(manifest_path)

    assert not result.ok
    assert result.mismatched_files == ()
    assert result.diagnostics == ("SNAPSHOT_ROOT_REQUIRED",)


def test_html_comment_decoy_cannot_hide_changed_real_archive(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    html = exports.html_path.read_text("utf-8")
    marker = '<script id="archive-data" type="application/json">'
    start = html.index(marker) + len(marker)
    end = html.index("</script>", start)
    payload = html[start:end]
    changed = payload.replace("private body two", "different body two", 1)
    assert changed != payload
    html = html[:start - len(marker)] + (
        "<!--" + marker + payload + "</script>-->" + marker + changed
    ) + html[end:]
    exports.html_path.write_text(html, "utf-8")

    with pytest.raises(ManifestError, match="manifest inputs disagree"):
        build_manifest(snapshot, exports, summary)

    manifest["exports"]["messages.html"] = {
        "sha256": sha256(exports.html_path),
        "size": exports.html_path.stat().st_size,
    }
    manifest_path = write_manifest_atomic(manifest, exports.root / "manifest.json")
    assert verify_delivery(
        manifest_path, snapshot_root=snapshot.root
    ).mismatched_files == ("messages.html",)


def test_html_duplicate_archive_id_is_rejected(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    html = exports.html_path.read_text("utf-8")
    html = html.replace(
        "</body>",
        '<script id="archive-data" type="application/json">{}</script></body>',
        1,
    )
    exports.html_path.write_text(html, "utf-8")

    with pytest.raises(ManifestError, match="unsafe export file"):
        build_manifest(snapshot, exports, summary)


@pytest.mark.parametrize(
    "decoy",
    [
        '<!--<script id="archive-data" type="application/json">{}</script>-->',
        '<![CDATA[<script id="archive-data" type="application/json">{}</script>]]>',
        '<script>const ignored = `<script id="archive-data" type="application/json">{}</script>',
        '<template><script id="archive-data" type="application/json">{}</script></template>',
        '<style><script id="archive-data" type="application/json">{}</script></style>',
        '<textarea><script id="archive-data" type="application/json">{}</script></textarea>',
    ],
)
def test_html_non_dom_decoys_do_not_replace_real_archive(
    tmp_path: Path, decoy: str
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    marker = '<script id="archive-data" type="application/json">'
    html = exports.html_path.read_text("utf-8").replace(marker, decoy + marker, 1)
    exports.html_path.write_text(html, "utf-8")

    manifest = build_manifest(snapshot, exports, summary)

    path = write_manifest_atomic(manifest, exports.root / "manifest.json")
    assert verify_delivery(path, snapshot_root=snapshot.root).ok


@pytest.mark.parametrize(
    "replacement",
    [
        '<script id="archive-data" type="text/plain">',
        '<div id="archive-data">',
    ],
)
def test_html_wrong_archive_element_is_rejected(
    tmp_path: Path, replacement: str
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    marker = '<script id="archive-data" type="application/json">'
    html = exports.html_path.read_text("utf-8").replace(marker, replacement, 1)
    exports.html_path.write_text(html, "utf-8")

    with pytest.raises(ManifestError, match="unsafe export file"):
        build_manifest(snapshot, exports, summary)


def test_html_unclosed_archive_is_rejected(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    html = exports.html_path.read_text("utf-8").replace("</script>", "", 1)
    exports.html_path.write_text(html, "utf-8")

    with pytest.raises(ManifestError, match="unsafe export file"):
        build_manifest(snapshot, exports, summary)


def test_html_archive_tokenizer_emits_bounded_chunks() -> None:
    payload = b"{" + b"x" * (2 * CHUNK_BYTES) + b"}"
    html = (
        b"<!doctype html><html><body>"
        b'<script id="archive-data" type="application/json">'
        + payload
        + b"</script></body></html>"
    )

    class BoundedReader(io.BytesIO):
        def read(self, size: int = -1) -> bytes:
            assert 0 < size <= CHUNK_BYTES
            return super().read(size)

    chunks = list(html_archive_chunks(BoundedReader(html)))
    assert b"".join(chunks) == payload
    assert max(map(len, chunks)) <= CHUNK_BYTES


@pytest.mark.parametrize("wrapper", ["template", "style", "textarea"])
def test_html_inert_or_raw_wrapper_cannot_supply_live_archive(
    tmp_path: Path, wrapper: str
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    marker = '<script id="archive-data" type="application/json">'
    html = exports.html_path.read_text("utf-8").replace(
        marker, f"<{wrapper}>" + marker, 1
    ).replace("</script>", f"</script></{wrapper}>", 1)
    exports.html_path.write_text(html, "utf-8")

    with pytest.raises(ManifestError, match="unsafe export file"):
        build_manifest(snapshot, exports, summary)

    manifest["exports"]["messages.html"] = {
        "sha256": sha256(exports.html_path),
        "size": exports.html_path.stat().st_size,
    }
    path = write_manifest_atomic(manifest, exports.root / "manifest.json")
    assert verify_delivery(path, snapshot_root=snapshot.root).mismatched_files == (
        "messages.html",
    )


def test_html_uppercase_nested_live_archive_is_accepted(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    marker = '<script id="archive-data" type="application/json">'
    html = exports.html_path.read_text("utf-8").replace(
        marker,
        '<SECTION><DIV><SCRIPT TYPE="application/json" ID="archive-data">',
        1,
    ).replace("</script>", "</SCRIPT></DIV></SECTION>", 1)
    exports.html_path.write_text(html, "utf-8")

    manifest = build_manifest(snapshot, exports, summary)
    path = write_manifest_atomic(manifest, exports.root / "manifest.json")
    assert verify_delivery(path, snapshot_root=snapshot.root).ok


def test_csv_formula_protection_is_part_of_verified_format(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    original = exports.csv_path.read_bytes()
    assert b"'=private formula body" in original
    exports.csv_path.write_bytes(original.replace(
        b"'=private formula body", b"=private formula body", 1
    ))

    with pytest.raises(ManifestError, match="unsafe export file"):
        build_manifest(snapshot, exports, summary)

    manifest["exports"]["messages.csv"] = {
        "sha256": sha256(exports.csv_path),
        "size": exports.csv_path.stat().st_size,
    }
    path = write_manifest_atomic(manifest, exports.root / "manifest.json")
    assert verify_delivery(path, snapshot_root=snapshot.root).mismatched_files == (
        "messages.csv",
    )


def test_verification_recomputes_full_record_parity_even_with_empty_message_id(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    document = json.loads(exports.json_path.read_text("utf-8"))
    assert document["messages"][0]["message_id"] == ""
    document["messages"][0]["content"] = "a different same-length value"
    exports.json_path.write_text(
        json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n",
        "utf-8",
    )
    manifest["exports"]["messages.json"]["sha256"] = sha256(exports.json_path)
    manifest["exports"]["messages.json"]["size"] = exports.json_path.stat().st_size
    manifest_path = write_manifest_atomic(manifest, exports.root / "manifest.json")

    result = verify_delivery(manifest_path)

    assert not result.ok
    assert result.mismatched_files == ("messages.json",)


def test_ordered_digest_detects_reordered_records_with_same_multiset(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    document = json.loads(exports.json_path.read_text("utf-8"))
    document["messages"].reverse()
    exports.json_path.write_text(
        json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n",
        "utf-8",
    )
    manifest["exports"]["messages.json"] = {
        "sha256": sha256(exports.json_path),
        "size": exports.json_path.stat().st_size,
    }
    manifest_path = write_manifest_atomic(manifest, exports.root / "manifest.json")

    result = verify_delivery(manifest_path)

    assert result.mismatched_files == ("messages.json",)


def test_duplicate_json_row_key_is_not_accepted_as_semantic_parity(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    original = '"content":"=private formula body"'
    replacement = '"content":"ignored duplicate","content":"=private formula body"'
    text = exports.json_path.read_text("utf-8").replace(original, replacement, 1)
    assert replacement in text
    exports.json_path.write_text(text, "utf-8")
    manifest["exports"]["messages.json"] = {
        "sha256": sha256(exports.json_path),
        "size": exports.json_path.stat().st_size,
    }
    manifest_path = write_manifest_atomic(manifest, exports.root / "manifest.json")

    assert verify_delivery(manifest_path).mismatched_files == ("messages.json",)


def test_duplicate_manifest_key_is_invalid_even_when_last_value_looks_valid(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    original = manifest_path.read_text("utf-8")
    manifest_path.write_text('{"manifest_version":999,' + original[1:], "utf-8")

    result = verify_delivery(manifest_path)

    assert result.mismatched_files == ("manifest.json",)


@pytest.mark.parametrize("field", ["csv_path", "json_path", "html_path"])
def test_one_changed_output_reports_only_that_relative_name(
    tmp_path: Path, field: str
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    before = {path.name: path.read_bytes() for path in exports.paths}
    changed = getattr(exports, field)
    changed.write_bytes(changed.read_bytes() + b"\nmodified")

    result = verify_delivery(manifest_path)

    assert result.mismatched_files == (changed.name,)
    assert {path.name: path.read_bytes() for path in exports.paths} == {
        **before,
        changed.name: before[changed.name] + b"\nmodified",
    }


def test_verifier_streams_export_json_without_json_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    monkeypatch.setattr(json, "load", lambda *args, **kwargs: pytest.fail("json.load"))

    assert verify_delivery(manifest_path, snapshot_root=snapshot.root).ok


def test_build_detects_earlier_export_changed_while_later_one_is_analyzed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    real_analyze = manifest_module.analyze

    def racing_analyze(path: Path):
        result = real_analyze(path)
        if path.name == "messages.html":
            exports.csv_path.write_bytes(exports.csv_path.read_bytes() + b"changed")
        return result

    monkeypatch.setattr(manifest_module, "analyze", racing_analyze)
    with pytest.raises(ManifestError, match="manifest inputs changed"):
        build_manifest(snapshot, exports, summary)


def test_verify_detects_earlier_export_changed_during_later_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    real_analyze = manifest_module.analyze

    def racing_analyze(path: Path):
        result = real_analyze(path)
        if path.name == "messages.html":
            exports.csv_path.write_bytes(exports.csv_path.read_bytes() + b"changed")
        return result

    monkeypatch.setattr(manifest_module, "analyze", racing_analyze)
    result = verify_delivery(manifest_path)

    assert result.mismatched_files == ("messages.csv",)


def test_verify_detects_manifest_mutation_during_export_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    real_analyze = manifest_module.analyze

    def racing_analyze(export_path: Path):
        result = real_analyze(export_path)
        if export_path.name == "messages.json":
            with path.open("ab") as target:
                target.write(b"INVALID")
        return result

    monkeypatch.setattr(manifest_module, "analyze", racing_analyze)

    result = verify_delivery(path, snapshot_root=snapshot.root)

    assert result.mismatched_files == ("manifest.json",)
    assert not result.ok


def test_verify_final_gate_brackets_exports_and_sources_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    real_read = manifest_files_module.read_verified
    changed = False

    def racing_read(file_path: Path, parser=None, *, maximum=manifest_files_module.MAX_EXPORT_BYTES):
        nonlocal changed
        result = real_read(file_path, parser, maximum=maximum)
        if file_path.name == "message.db" and parser is None and not changed:
            changed = True
            with exports.csv_path.open("ab") as target:
                target.write(b"INVALID")
        return result

    monkeypatch.setattr(manifest_files_module, "read_verified", racing_read)

    result = verify_delivery(path, snapshot_root=snapshot.root)

    assert changed
    assert result.mismatched_files == ("messages.csv",)
    assert not result.ok


def test_batch_gate_detects_earlier_file_changed_during_final_hash_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    real_read = manifest_files_module.read_verified

    def racing_read(path: Path, parser=None, *, maximum=manifest_files_module.MAX_EXPORT_BYTES):
        result = real_read(path, parser, maximum=maximum)
        if path.name == "messages.html":
            exports.csv_path.write_bytes(exports.csv_path.read_bytes() + b"changed")
        return result

    monkeypatch.setattr(manifest_files_module, "read_verified", racing_read)

    with pytest.raises(ManifestError, match="manifest inputs changed"):
        build_manifest(snapshot, exports, summary)


def test_unsafe_manifest_entry_is_reported_without_reading_outside_delivery(
    tmp_path: Path,
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    manifest["exports"]["../outside.txt"] = manifest["exports"].pop("messages.csv")
    manifest_path = exports.root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), "utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("must stay", "utf-8")

    result = verify_delivery(manifest_path)

    assert not result.ok
    assert result.mismatched_files == ("../outside.txt",)
    assert outside.read_text("utf-8") == "must stay"


def test_build_rejects_hardlinked_export(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    victim = tmp_path / "victim"
    victim.write_bytes(exports.csv_path.read_bytes())
    exports.csv_path.unlink()
    try:
        os.link(victim, exports.csv_path)
    except OSError:
        pytest.skip("hard links unavailable")

    with pytest.raises(ManifestError, match="unsafe export file"):
        build_manifest(snapshot, exports, summary)
    assert victim.exists()


def test_verification_rejects_hardlink_and_preserves_both_names(tmp_path: Path) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest_path = write_manifest_atomic(
        build_manifest(snapshot, exports, summary), exports.root / "manifest.json"
    )
    original = exports.html_path.read_bytes()
    victim = tmp_path / "victim.html"
    victim.write_bytes(original)
    exports.html_path.unlink()
    try:
        os.link(victim, exports.html_path)
    except OSError:
        pytest.skip("hard links unavailable")

    result = verify_delivery(manifest_path)

    assert result.mismatched_files == ("messages.html",)
    assert victim.read_bytes() == original
    assert exports.html_path.read_bytes() == original


def test_atomic_replace_failure_keeps_old_manifest_and_cleans_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    manifest = build_manifest(snapshot, exports, summary)
    destination = write_manifest_atomic(manifest, exports.root / "manifest.json")
    old = destination.read_bytes()

    def fail(_source: Path, _destination: Path) -> None:
        raise OSError("private operating-system detail")

    monkeypatch.setattr(manifest_module, "_atomic_replace", fail)
    with pytest.raises(ManifestError, match="^manifest write failed$"):
        write_manifest_atomic(manifest, destination)

    assert destination.read_bytes() == old
    assert not (destination.parent / "manifest.json.partial").exists()


@pytest.mark.parametrize("unsafe", ["../outside.db", "C:/outside.db", "a\\b.db"])
def test_build_rejects_unsafe_snapshot_names(tmp_path: Path, unsafe: str) -> None:
    snapshot, exports, summary = delivery(tmp_path)
    poisoned = SnapshotResult(
        snapshot.root,
        snapshot.files,
        {unsafe: next(iter(snapshot.source_hashes.values()))},
    )

    with pytest.raises(ManifestError, match="unsafe snapshot file"):
        build_manifest(poisoned, exports, summary)


def test_empty_delivery_summary_uses_null_range(tmp_path: Path) -> None:
    snapshot_root = tmp_path / "snapshot"
    snapshot_root.mkdir()
    source = snapshot_root / "empty.db"
    source.write_bytes(b"empty")
    snapshot = SnapshotResult(
        snapshot_root,
        (source,),
        {"empty.db": hashlib.sha256(b"empty").hexdigest()},
    )
    output = tmp_path / "delivery"
    metadata = {
        "application_version": "4.1.13.63",
        "adapter_version": "wechat-4.1.13.63-v1",
    }
    exports = ExportResult(
        export_csv(Index([]), output),
        export_json(Index([]), output, metadata),
        export_html(Index([]), output, metadata),
    )
    summary = ExportSummary(
        "4.1.13.63", "wechat-4.1.13.63-v1", 0, 0, 0, None, None
    )

    manifest = build_manifest(snapshot, exports, summary)

    assert manifest["summary"]["earliest"] is None
    assert manifest["summary"]["latest"] is None
    assert manifest["parity"]["record_count"] == 0
