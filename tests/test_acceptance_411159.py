"""Exercise the independent live runner without a live account or process."""

from dataclasses import replace
import importlib.util
from pathlib import Path
import json
import sqlite3

import pytest
import zstandard

from wtx.discovery_windows import ProcessInfo
from wtx.schema import Wechat411159Adapter
from test_messages import _make_411365_shard
from fixture_factory import FIXTURE_SECRET, _add_reserved_bytes, encrypt_database_bytes
from wtx.access_model import AccessMaterial
from wtx.privacy import SecretBytes
from wtx.snapshot import SnapshotService
from wtx.sqlcipher import Wechat411159Adapter as Cipher159


_spec = importlib.util.spec_from_file_location("acceptance159",
    Path(__file__).resolve().parents[1] / "scripts" / "live_acceptance_411159.py")
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)


def _root(tmp_path):
    root = tmp_path / "current-account"
    for role in ("contact", "message", "session"):
        (root / "db_storage" / role).mkdir(parents=True)
    return root


def test_binder_requires_exact_version_and_explicit_account(tmp_path):
    root = _root(tmp_path)
    process = ProcessInfo(1, tmp_path / "Weixin.exe", "4.1.15.9", root.name)
    result = runner.bind_account(root, (process,))
    assert result.account_root == root.resolve()
    with pytest.raises(RuntimeError, match="ACCOUNT_MISMATCH"):
        runner.bind_account(root, (replace(process, account_id="different-account"),))
    with pytest.raises(RuntimeError, match="TARGET_VERSION_NOT_RUNNING"):
        runner.bind_account(root, (replace(process, version="4.1.13.65"),))
    with pytest.raises(RuntimeError, match="PROCESS_OR_ACCOUNT_AMBIGUOUS"):
        runner.bind_account(root, (process, replace(process, account_id="another-account")))


def test_oracle_matches_text_prefix_seconds_milliseconds_and_zstd(tmp_path):
    shard = tmp_path / "message_0.db"
    compressed = zstandard.ZstdCompressor().compress("alice:\n压缩文字".encode("gbk"))
    _make_411365_shard(shard, [(1, "alice"), (2, "room@chatroom")], {
        "alice": [(1, 1, 1, 1_700_000_000, "title:\nbody", None),
                  (2, 3, 1, 1_700_000_001, "image", None),
                  (3, 1, 1, 1_700_000_002, "", None)],
        "room@chatroom": [(1, 0x10001, 1, 1_700_000_003_000, "stale", compressed)],
    })
    result = runner.check_shard(shard, Wechat411159Adapter.candidate_profile())
    assert result["message_tables"] == 2
    assert result["source_text_rows"] == 3
    assert result["empty_text_rows"] == 1
    assert result["parsed_text_rows"] == 2
    assert result["sender_time_content_parity"] is True
    assert len(result["schema_fingerprint"]) == 64
    assert "alice" not in str(result) and "压缩文字" not in str(result)


def test_oracle_ignores_blank_name2id_placeholder_rows(tmp_path):
    shard = tmp_path / "message_0.db"
    _make_411365_shard(shard, [(1, "alice")], {
        "alice": [(1, 1, 1, 1_700_000_000, "body", None)],
    })
    with sqlite3.connect(shard) as connection:
        connection.execute(
            "INSERT INTO Name2Id(rowid, user_name) VALUES (?, ?)", (99, "   "))

    result = runner.check_shard(
        shard, Wechat411159Adapter.candidate_profile())

    assert result["parsed_text_rows"] == 1
    assert result["ignored_name_rows"] == 1


def test_oracle_fails_on_unmapped_conversation_not_silent_omission(tmp_path):
    shard = tmp_path / "message_0.db"
    _make_411365_shard(shard, [(1, "alice")], {
        "unknown": [(1, 1, 1, 1_700_000_000, "body", None)]})
    with pytest.raises(ValueError, match="CONVERSATION_MAPPING_MISSING"):
        runner.check_shard(shard, Wechat411159Adapter.candidate_profile())


def test_oracle_detects_parser_sender_corruption(tmp_path, monkeypatch):
    shard = tmp_path / "message_0.db"
    _make_411365_shard(shard, [(1, "alice")], {
        "alice": [(1, 1, 1, 1_700_000_000, "body", None)]})
    original = runner.iter_text_messages
    def corrupted(*args):
        result = original(*args)
        records = list(result.messages)
        return result._replace(messages=iter([replace(row, sender_id="wrong") for row in records]))
    monkeypatch.setattr(runner, "iter_text_messages", corrupted)
    with pytest.raises(ValueError, match="MESSAGE_SEMANTICS_MISMATCH"):
        runner.check_shard(shard, Wechat411159Adapter.candidate_profile())


@pytest.mark.parametrize("export_mode,target_version,oracle_failure,has_text", (
    (False, "4.1.15.9", False, True),
    (True, "4.1.15.9", False, True),
    (True, "4.1.15.10", False, True),
    (True, "4.1.15.13", False, True),
    (True, "4.1.15.10", True, True),
    (True, "4.1.15.10", False, False),
))
def test_runner_full_pipeline_emits_only_pending_aggregate_evidence(
    tmp_path, monkeypatch, capsys, export_mode, target_version, oracle_failure,
    has_text,
):
    root = _root(tmp_path)
    contact = root / "db_storage" / "contact" / "contact.db"
    with sqlite3.connect(contact) as connection:
        connection.execute("CREATE TABLE contact (username TEXT, nick_name TEXT, "
            "remark TEXT, alias TEXT, delete_flag INTEGER)")
        connection.execute("INSERT INTO contact VALUES ('alice','Alice','','',0)")
        connection.execute("CREATE TABLE members (room_id TEXT, member_id TEXT)")
        connection.execute("INSERT INTO members VALUES ('room@chatroom','alice')")
    shard = root / "db_storage" / "message" / "message_0.db"
    local_type = 1 if has_text else 3
    _make_411365_shard(shard, [(1, "alice"), (2, "room@chatroom")], {
        "alice": [(1, local_type, 1, 1_700_000_000, "private-direct", None)],
        "room@chatroom": [(1, local_type, 1, 1_700_000_001,
            "alice:\nprivate-group", None)]})
    secrets = {}
    for path in (contact, shard):
        _add_reserved_bytes(path, Cipher159.parameters.reserve_size)
        path.write_bytes(encrypt_database_bytes(path.read_bytes(), FIXTURE_SECRET,
            Cipher159.parameters))
        secrets[path.relative_to(root).as_posix()] = SecretBytes(FIXTURE_SECRET)
    material = AccessMaterial(secrets, adapter_version="wechat-4.1.15.9-v1")
    calls = 0
    class Processes:
        def running_wechat(self):
            nonlocal calls
            calls += 1
            return (ProcessInfo(1, tmp_path / "Weixin.exe", target_version, root.name),) if calls == 1 else ()
    class Provider:
        def collect(self, *_args):
            return material
    access_provider_versions = []
    def family_provider(version, **_kwargs):
        access_provider_versions.append(version)
        return Provider()
    monkeypatch.setattr(runner, "WindowsProcessSource", Processes)
    monkeypatch.setattr(runner, "WindowsReadableRegionSource", lambda: None)
    monkeypatch.setattr(runner, "provider_for",
        lambda version, **_kw: (_ for _ in ()).throw(
            AssertionError("REFERENCE_PROVIDER_BYPASSED"))
        if version == "4.1.15.13" else Provider())
    monkeypatch.setattr(runner, "access_provider_for_version", family_provider)
    if oracle_failure:
        monkeypatch.setattr(runner, "check_shard",
            lambda *_args, **_kw: (_ for _ in ()).throw(
                ValueError("NAME2ID_INVALID")))
    monkeypatch.setattr(runner, "SnapshotService", lambda: SnapshotService(process_names=lambda: ()))
    original_job = runner.ExportJob
    monkeypatch.setattr(runner, "ExportJob", lambda **kw: original_job(
        snapshot_service=SnapshotService(process_names=lambda: ()), **kw))
    validation_root = tmp_path / "validation"
    monkeypatch.setattr(runner, "VALIDATION_ROOT", validation_root)
    args = ["--account-root", str(root)]
    if target_version != "4.1.15.9":
        args.extend(("--target-version", target_version))
    if export_mode:
        args.extend(("--export-mode", "--output-root", str(validation_root)))
    code = runner.main(args)
    output = capsys.readouterr().out
    if target_version == "4.1.15.13":
        assert access_provider_versions == ["4.1.15.13"]
    if oracle_failure or not has_text:
        assert code == 2
        assert "EXPORT_STATUS=INCOMPLETE" in output
        if oracle_failure:
            assert "ERROR_CODE=NAME2ID_INVALID" in output
        assert not list(validation_root.glob("export-*/export-evidence.json"))
        return
    assert code == 0
    pattern = ("export-*/export-evidence.json" if export_mode
        else "run-*/acceptance-evidence.json")
    evidence_paths = list(validation_root.glob(pattern))
    assert len(evidence_paths) == 1
    evidence = json.loads(evidence_paths[0].read_text("utf-8"))
    assert evidence["total_message_count"] == 2
    assert evidence["delivery_verified"] is True
    assert evidence["production_enabled"] is False
    assert evidence["validation_only_gate_bypass"] is True
    assert "private-direct" not in str(evidence) and root.name not in str(evidence)
    assert not list(validation_root.glob("*/snapshot/**/.probe-plaintext/*.db"))
    assert not material.by_relative_path
    if export_mode:
        assert "EXPORT_STATUS=PASS" in output
        assert "EXPORTED_MESSAGES=2" in output
        assert "EXPORT_FOLDER=" in output
        if target_version == "4.1.15.10":
            assert evidence["message_shards"]
            assert "CIPHER_SCHEMA_SEMANTICS=PASS" in output
    else:
        assert "LIVE_ACCEPTANCE=PASS" in output
