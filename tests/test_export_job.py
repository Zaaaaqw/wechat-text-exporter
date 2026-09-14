"""Synthetic, end-to-end contracts for the export orchestration boundary."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
import sqlite3
from threading import Event

import pytest

from fixture_factory import (
    _add_reserved_bytes, _encrypt_wal_bytes, encrypt_database_bytes,
    FIXTURE_SECRET,
)
from wtx.access_model import AccessMaterial
from wtx.discovery import DiscoveryResult
from wtx.manifest import verify_delivery
from wtx.manifest_models import ManifestError
from wtx.privacy import SecretBytes
from wtx.schema import (
    DatabaseRole, TableAdapter, Wechat411363Adapter,
    Wechat411363MessageAdapter, Wechat411365Adapter,
    Wechat411365MessageAdapter,
)
from wtx.snapshot import SnapshotResult, SnapshotService
from wtx.sqlcipher import Wechat411363Adapter as CipherAdapter
from wtx.export_job import (
    ExportJob, ExportJobError, ExportRequest, ProgressStatus,
    classify_411365_snapshot_roles,
)


def _adapter() -> Wechat411363Adapter:
    return Wechat411363Adapter(
        (
            TableAdapter(DatabaseRole.CONTACTS, (("stable_id", "user_id"), ("nickname", "nick"),
                ("remark", "note"), ("alias", "handle"), ("deleted", "is_deleted"))),
            TableAdapter(DatabaseRole.GROUP_MEMBERS, (("group_id", "room_id"),
                ("member_id", "user_id"), ("display_name", "room_name"))),
            TableAdapter(DatabaseRole.MESSAGES, (("message_id", "msg_id"),
                ("conversation_id", "talker"), ("sender_id", "sender"),
                ("sent_at", "create_time"), ("message_type", "type"),
                ("message_subtype", "subtype"), ("direction", "is_sender"),
                ("content", "body"))),
        ),
        message=Wechat411363MessageAdapter(
            content_rules=(("1", "0", "plain"),),
            direction_rules=(("0", "incoming"), ("1", "outgoing")),
            local_account_id="self",
        ),
    )


def _encrypted_database(path: Path, *, messages: bool = True, wal: bool = False,
                        contacts: bool = True, empty_messages: bool = False,
                        people_rows=None, member_rows=None, group_members: bool = True,
                        message_rows=None) -> None:
    plain = path.with_suffix(".plain")
    connection = sqlite3.connect(plain)
    try:
        connection.execute("PRAGMA page_size=4096")
        connection.execute("VACUUM")
        if contacts:
            connection.execute("CREATE TABLE people (user_id TEXT, nick TEXT, note TEXT, handle TEXT, is_deleted INTEGER)")
        if group_members:
            connection.execute("CREATE TABLE members (room_id TEXT, user_id TEXT, room_name TEXT)")
        if contacts:
            connection.executemany("INSERT INTO people VALUES (?,?,?,?,?)", people_rows if people_rows is not None else [
                ("alice", "艾丽丝", "", "", 0),
                ("bob", "鲍勃", "", "", 0),
                ("room@chatroom", "项目群", "", "", 0),
                ("self", "我", "", "", 0),
            ])
        if group_members:
            connection.executemany("INSERT INTO members VALUES (?,?,?)", member_rows if member_rows is not None else [
                ("room@chatroom", "bob", "群内小鲍")
            ])
        if messages:
            connection.execute("CREATE TABLE Msg_0a (msg_id TEXT, talker TEXT, sender TEXT, create_time INTEGER, type INTEGER, subtype INTEGER, is_sender INTEGER, body BLOB)")
            if not empty_messages:
                connection.executemany("INSERT INTO Msg_0a VALUES (?,?,?,?,?,?,?,?)", message_rows if message_rows is not None else [
                    ("m1", "alice", "alice", 1700000000, 1, 0, 0, "你好"),
                    ("m2", "room@chatroom", "bob", 1700000001, 1, 0, 0, "群聊正文"),
                    ("m3", "alice", "self", 1700000002, 1, 0, 1, "再见"),
                ])
        connection.commit()
    finally:
        connection.close()
    _add_reserved_bytes(plain, CipherAdapter.parameters.reserve_size)
    if wal:
        connection = sqlite3.connect(plain)
        try:
            assert connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            connection.execute("PRAGMA wal_autocheckpoint=0")
            connection.execute(
                "INSERT INTO Msg_0a VALUES (?,?,?,?,?,?,?,?)",
                ("m4", "alice", "alice", 1700000003, 1, 0, 0, "仅在WAL"),
            )
            connection.commit()
            main_plain = plain.read_bytes()
            wal_plain = plain.with_name(plain.name + "-wal").read_bytes()
        finally:
            connection.close()
        salt = bytes(range(16, 32))
        path.write_bytes(encrypt_database_bytes(
            main_plain, FIXTURE_SECRET, CipherAdapter.parameters, salt=salt
        ))
        path.with_name(path.name + "-wal").write_bytes(_encrypt_wal_bytes(
            wal_plain, FIXTURE_SECRET, CipherAdapter.parameters, salt
        ))
    else:
        path.write_bytes(encrypt_database_bytes(plain.read_bytes(), FIXTURE_SECRET, CipherAdapter.parameters))
    plain.unlink()


class Provider:
    def __init__(self, paths: tuple[str, ...]) -> None:
        self.paths = paths
        self.materials: list[AccessMaterial] = []

    def collect(self, discovery: DiscoveryResult, cancel: Event) -> AccessMaterial:
        result = AccessMaterial({name: SecretBytes(FIXTURE_SECRET) for name in self.paths})
        self.materials.append(result)
        return result


def _fixture(tmp_path: Path, *, bad_shard: bool = False, running: bool = False, wal: bool = False,
             corrupt_cipher: bool = False, main_messages: bool = True, contacts: bool = True,
             empty_messages: bool = False):
    account = tmp_path / "account"
    storage = account / "db_storage"
    storage.mkdir(parents=True)
    _encrypted_database(storage / "main.db", wal=wal, messages=main_messages,
                        contacts=contacts, empty_messages=empty_messages)
    paths = ["db_storage/main.db"]
    if bad_shard:
        _encrypted_database(storage / "bad.db", messages=False)
        if corrupt_cipher:
            with (storage / "bad.db").open("r+b") as stream:
                stream.truncate(100)
        paths.append("db_storage/bad.db")
    discovery = DiscoveryResult(Path("Weixin.exe"), "4.1.13.63", 123, "account", account, storage)
    provider = Provider(tuple(paths))
    role_paths = {
        DatabaseRole.CONTACTS: ("main.db",),
        DatabaseRole.GROUP_MEMBERS: ("main.db",),
        DatabaseRole.MESSAGES: ("main.db",) + (("bad.db",) if bad_shard else ()),
    }
    job = ExportJob(
        discover=lambda _request: discovery,
        access_provider=provider,
        snapshot_service=SnapshotService(process_names=lambda: ("weixin.exe",) if running else ()),
        schema_adapter=_adapter(),
        cipher_parameters=CipherAdapter.parameters,
        database_roles=role_paths,
        synthetic_fixture=True,
    )
    request = ExportRequest(tmp_path / "work", tmp_path / "snapshot", tmp_path / "exports")
    return job, request, provider, storage, discovery


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_synthetic_complete_export_and_source_unchanged(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    before = _hash(storage / "main.db")
    events = []
    summary = job.run(request, events.append, Event())
    assert [event.phase.value for event in events] == [
        "DISCOVERED", "ACCESS_READY", "SNAPSHOT_READY", "DECODED",
        "PARSED", "EXPORTED", "VERIFIED",
    ]
    assert events[-2].status is ProgressStatus.STAGED
    assert events[-1].status is ProgressStatus.VERIFIED
    assert summary.total_message_count == 3
    assert summary.successful_shards == ("main.db",)
    assert events[-1].completed_shards == 1
    assert summary.single_conversation_count == 1
    assert summary.group_conversation_count == 1
    assert _hash(storage / "main.db") == before
    assert provider.materials[0].by_relative_path == {}
    delivery = job.last_delivery
    assert delivery is not None and delivery.is_dir()
    assert {path.name for path in delivery.iterdir() if path.name.startswith("messages.")} == {
        "messages.csv", "messages.json", "messages.html",
    }
    assert verify_delivery(delivery / "manifest.json", snapshot_root=request.snapshot_root).ok
    assert json.loads((delivery / "messages.json").read_text("utf-8"))["messages"][1]["sender_name"] == "群内小鲍"


def test_411365_requires_matching_schema_version_and_separate_profile(tmp_path: Path) -> None:
    job, request, provider, _, discovery = _fixture(tmp_path)
    updated = replace(discovery, version="4.1.13.65")
    job._discover = lambda _request: updated
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "UNSUPPORTED_VERSION"
    assert provider.materials == []

    fixture = _adapter()
    assert fixture.message is not None
    job._schema_adapter = Wechat411365Adapter(
        fixture.tables,
        message=Wechat411365MessageAdapter(
            fixture.message.content_rules,
            fixture.message.direction_rules,
            fixture.message.local_account_id,
        ),
    )
    summary = job.run(request, lambda _: None, Event())
    assert summary.application_version == "4.1.13.65"
    assert job.last_delivery is not None


def test_411365_snapshot_roles_classify_text_shards_without_auxiliary_databases(
    tmp_path: Path,
) -> None:
    names = {
        "contact/contact.db": "0" * 64,
        "contact/contact_fts.db": "0" * 64,
        **{f"message/message_{index}.db": "0" * 64 for index in range(7)},
        **{f"message/biz_message_{index}.db": "0" * 64 for index in range(5)},
        "message/message_fts.db": "0" * 64,
        "message/message_resource.db": "0" * 64,
        "message/media_0.db": "0" * 64,
        "session/session.db": "0" * 64,
        "message/message-00.db-wal": "0" * 64,
        "message/nested/message_0.db": "0" * 64,
    }
    snapshot = SnapshotResult(tmp_path, (), names)
    roles = classify_411365_snapshot_roles(snapshot)
    assert roles[DatabaseRole.CONTACTS] == ("contact/contact.db",)
    assert roles[DatabaseRole.GROUP_MEMBERS] == roles[DatabaseRole.CONTACTS]
    assert len(roles[DatabaseRole.MESSAGES]) == 12
    assert all(name.startswith("message/") for name in roles[DatabaseRole.MESSAGES])
    assert "message/message_fts.db" not in roles[DatabaseRole.MESSAGES]
    assert "message/nested/message_0.db" not in roles[DatabaseRole.MESSAGES]
    assert "session/session.db" not in {
        name for role_names in roles.values() for name in role_names
    }


def test_411365_production_wiring_fails_closed_without_acceptance_evidence(
    tmp_path: Path,
) -> None:
    _, request, provider, _, discovery = _fixture(tmp_path)
    job = ExportJob.for_wechat_411365(
        discover=lambda _request: replace(discovery, version="4.1.13.65"),
        access_provider=provider,
        validation_report=tmp_path / "missing-acceptance.md",
    )
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "PROFILE_UNVALIDATED"
    assert provider.materials == []


def test_411365_production_wiring_uses_validated_profile_and_report() -> None:
    job = ExportJob.for_wechat_411365()

    job._require_profile()
    assert job._schema_adapter is not None
    assert job._schema_adapter.real_database_verified
    assert job._schema_adapter.message_semantics_verified


def test_dynamic_roles_accept_unrelated_snapshot_database_and_merge_contacts(
    tmp_path: Path,
) -> None:
    account = tmp_path / "account"
    storage = account / "db_storage"
    for family in ("contact", "message", "session"):
        (storage / family).mkdir(parents=True)
    _encrypted_database(
        storage / "contact" / "a.db", messages=False,
        people_rows=[("alice", "艾丽丝", "", "", 0)], member_rows=[],
    )
    _encrypted_database(
        storage / "contact" / "b.db", messages=False,
        people_rows=[("alice", "", "跨库备注", "", 0), ("bob", "鲍勃", "", "", 0)],
        member_rows=[("room@chatroom", "bob", "跨库群昵称")],
    )
    _encrypted_database(
        storage / "message" / "message_0.db", contacts=False, group_members=False,
    )
    _encrypted_database(
        storage / "session" / "aux.db", messages=False, contacts=False,
        group_members=False,
    )
    relatives = (
        "db_storage/contact/a.db", "db_storage/contact/b.db",
        "db_storage/message/message_0.db", "db_storage/session/aux.db",
    )
    discovery = DiscoveryResult(
        Path("Weixin.exe"), "4.1.13.63", 123, "account", account, storage,
    )
    job = ExportJob(
        discover=lambda _request: discovery,
        access_provider=Provider(relatives),
        snapshot_service=SnapshotService(process_names=lambda: ()),
        schema_adapter=_adapter(), cipher_parameters=CipherAdapter.parameters,
        database_role_resolver=classify_411365_snapshot_roles,
        synthetic_fixture=True,
    )
    request = ExportRequest(
        tmp_path / "work", tmp_path / "snapshot", tmp_path / "exports",
    )
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert summary.successful_shards == ("message_0.db",)
    assert job.last_delivery is not None
    rows = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"]
    assert rows[0]["sender_name"] == "跨库备注"
    assert rows[1]["sender_name"] == "跨库群昵称"
    assert not (request.snapshot_root / "session" / ".decoded" / "aux.db").exists()


@pytest.mark.parametrize("destination", ("working_root", "snapshot_root", "export_root"))
def test_destination_inside_source_tree_rejected_before_any_write(
    tmp_path: Path, destination: str,
) -> None:
    job, request, provider, storage, discovery = _fixture(tmp_path)
    before = tuple((path.relative_to(discovery.account_root).as_posix(), _hash(path))
                   for path in discovery.account_root.rglob("*") if path.is_file())
    unsafe = storage / "nested" / destination
    request = replace(request, **{destination: unsafe})
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "INVALID_DESTINATION"
    assert provider.materials == []
    assert not unsafe.exists()
    assert before == tuple((path.relative_to(discovery.account_root).as_posix(), _hash(path))
                           for path in discovery.account_root.rglob("*") if path.is_file())


@pytest.mark.parametrize("destination", ("working_root", "snapshot_root", "export_root"))
def test_destination_alias_into_source_tree_rejected(
    tmp_path: Path, destination: str,
) -> None:
    job, request, provider, storage, discovery = _fixture(tmp_path)
    alias = tmp_path / "source-alias"
    try:
        alias.symlink_to(storage, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    request = replace(request, **{destination: alias / "nested"})
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "INVALID_DESTINATION"
    assert provider.materials == []
    assert not (storage / "nested").exists()


def test_lexical_alias_into_source_tree_rejected_without_symlink_support(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    alias = storage / ".." / "db_storage" / "nested"
    request = replace(request, export_root=alias)
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "INVALID_DESTINATION"
    assert provider.materials == []
    assert not (storage / "nested").exists()


@pytest.mark.parametrize("destination", ("snapshot_root", "export_root"))
def test_destination_roots_must_not_overlap(
    tmp_path: Path, destination: str,
) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    request = replace(request, **{destination: request.working_root / "nested"})
    before = _hash(storage / "main.db")
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "INVALID_DESTINATION"
    assert provider.materials == []
    assert _hash(storage / "main.db") == before
    assert not request.working_root.exists()


def test_profile_is_unvalidated_without_synthetic_boundary(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path)
    job.synthetic_fixture = False
    with pytest.raises(ExportJobError, match="PROFILE_UNVALIDATED"):
        job.run(request, lambda _: None, Event())
    assert provider.materials == []


def test_verified_flags_without_acceptance_document_still_fail_closed(tmp_path: Path) -> None:
    from dataclasses import replace
    job, request, provider, _, _ = _fixture(tmp_path)
    job.synthetic_fixture = False
    assert job._schema_adapter is not None and job._schema_adapter.message is not None
    job._schema_adapter = replace(
        job._schema_adapter, real_database_verified=True,
        message=replace(job._schema_adapter.message, real_database_verified=True),
    )
    job._validation_report = tmp_path / "missing-acceptance.md"
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "PROFILE_UNVALIDATED"
    assert provider.materials == []


def test_partial_parsed_shard_reports_omission_and_verifies_remaining_rows(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path, bad_shard=True)
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert any(item.code == "SCHEMA_UNSUPPORTED" for item in job.last_diagnostics)
    assert summary.diagnostics == job.last_diagnostics
    assert provider.materials[0].by_relative_path == {}
    assert job.last_delivery is not None
    assert verify_delivery(job.last_delivery / "manifest.json", snapshot_root=request.snapshot_root).ok
    metadata = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["metadata"]
    assert any(item["code"] == "SCHEMA_UNSUPPORTED" for item in metadata["diagnostics"])


def test_partial_encrypted_shard_reports_omission_and_verifies_remaining_rows(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path, bad_shard=True, corrupt_cipher=True)
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert any(item.code == "SHARD_DECODE_FAILED" and item.detail == "TRUNCATED_PAGE"
               for item in job.last_diagnostics)
    assert summary.diagnostics == job.last_diagnostics
    assert job.last_delivery is not None
    metadata = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["metadata"]
    assert any(item["code"] == "SHARD_DECODE_FAILED" for item in metadata["diagnostics"])
    assert provider.materials[0].by_relative_path == {}


def test_hmac_damaged_message_only_shard_isolated_with_diagnostic(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path, bad_shard=True)
    with (storage / "bad.db").open("r+b") as stream:
        stream.seek(100)
        original = stream.read(1)
        stream.seek(100)
        stream.write(bytes([original[0] ^ 1]))
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert any(item.code == "SHARD_DECODE_FAILED" and item.detail == "AUTHENTICATION_FAILED"
               for item in summary.diagnostics)
    assert job.last_delivery is not None
    assert verify_delivery(job.last_delivery / "manifest.json", snapshot_root=request.snapshot_root).ok
    assert provider.materials[0].by_relative_path == {}


def test_all_message_shards_bad_stops_without_final_delivery(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path, main_messages=False)
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "ALL_SHARDS_FAILED"
    assert not tuple(request.export_root.glob("run-*"))
    assert provider.materials[0].by_relative_path == {}


def test_media_only_message_shard_exports_verified_empty_archive(tmp_path: Path) -> None:
    from dataclasses import replace
    job, request, provider, _, _ = _fixture(tmp_path)
    assert job._schema_adapter is not None and job._schema_adapter.message is not None
    job._schema_adapter = replace(
        job._schema_adapter,
        message=replace(job._schema_adapter.message, content_rules=(("2", "0", "plain"),)),
    )
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 0
    assert summary.single_conversation_count == summary.group_conversation_count == 0
    assert summary.earliest is summary.latest is None
    assert job.last_delivery is not None
    assert verify_delivery(job.last_delivery / "manifest.json", snapshot_root=request.snapshot_root).ok
    assert json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"] == []
    assert json.loads((job.last_delivery / "manifest.json").read_text("utf-8"))["summary"]["total_message_count"] == 0
    assert provider.materials[0].by_relative_path == {}


def test_empty_message_table_exports_verified_zero_count(tmp_path: Path) -> None:
    job, request, _, _, _ = _fixture(tmp_path, empty_messages=True, bad_shard=True)
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 0
    assert any(item.code == "SCHEMA_UNSUPPORTED" for item in summary.diagnostics)
    assert job.last_delivery is not None
    assert verify_delivery(job.last_delivery / "manifest.json", snapshot_root=request.snapshot_root).ok
    assert json.loads((job.last_delivery / "manifest.json").read_text("utf-8"))["summary"]["total_message_count"] == 0


def test_missing_contact_table_falls_back_to_stable_id_with_quality_warning(tmp_path: Path) -> None:
    job, request, _, _, _ = _fixture(tmp_path, contacts=False)
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert any(item.code == "CONTACTS_UNAVAILABLE" for item in job.last_diagnostics)
    assert summary.diagnostics == job.last_diagnostics
    assert job.last_delivery is not None
    rows = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"]
    assert rows[0]["sender_name"] == "alice"


def test_all_contact_and_member_databases_are_merged_deterministically(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    _encrypted_database(
        storage / "extra.db", messages=False,
        people_rows=[("alice", "", "跨库备注", "", 0)],
        member_rows=[("room@chatroom", "bob", "AAA-跨库群昵称")],
    )
    provider.paths = ("db_storage/main.db", "db_storage/extra.db")
    job._database_roles[DatabaseRole.CONTACTS] = ("main.db", "extra.db")
    job._database_roles[DatabaseRole.GROUP_MEMBERS] = ("main.db", "extra.db")
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert job.last_delivery is not None
    rows = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"]
    assert rows[0]["sender_name"] == "跨库备注"
    assert rows[1]["sender_name"] == "AAA-跨库群昵称"
    assert verify_delivery(job.last_delivery / "manifest.json", snapshot_root=request.snapshot_root).ok


def test_missing_later_contact_table_warns_without_dropping_other_contacts(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    _encrypted_database(storage / "extra.db", messages=False, contacts=False)
    provider.paths = ("db_storage/main.db", "db_storage/extra.db")
    job._database_roles[DatabaseRole.CONTACTS] = ("main.db", "extra.db")
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert any(item.code == "CONTACTS_UNAVAILABLE" and item.relative_path == "extra.db"
               for item in summary.diagnostics)
    assert job.last_delivery is not None
    rows = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"]
    assert rows[0]["sender_name"] == "艾丽丝"


def test_missing_later_member_table_warns_without_dropping_other_members(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    _encrypted_database(storage / "extra.db", messages=False, group_members=False)
    provider.paths = ("db_storage/main.db", "db_storage/extra.db")
    job._database_roles[DatabaseRole.GROUP_MEMBERS] = ("main.db", "extra.db")
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 3
    assert any(item.code == "GROUP_MEMBERS_UNAVAILABLE" and item.relative_path == "extra.db"
               for item in summary.diagnostics)
    assert job.last_delivery is not None
    rows = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"]
    assert rows[1]["sender_name"] == "群内小鲍"


def test_partial_shard_diagnostics_survive_verified_index_reuse(tmp_path: Path) -> None:
    job, request, _, _, _ = _fixture(tmp_path, bad_shard=True)
    first = job.run(request, lambda _: None, Event())
    second = job.run(request, lambda _: None, Event())
    assert second.total_message_count == first.total_message_count == 3
    assert second.successful_shards == first.successful_shards == ("main.db",)
    assert second.diagnostics == first.diagnostics == job.last_diagnostics
    assert any(item.code == "SCHEMA_UNSUPPORTED" for item in second.diagnostics)


def test_successful_shard_count_survives_multiple_shards_and_resume(tmp_path: Path) -> None:
    job, request, _, storage, _ = _fixture(tmp_path, bad_shard=True)
    _encrypted_database(storage / "bad.db")
    first = job.run(request, lambda _: None, Event())
    second = job.run(request, lambda _: None, Event())
    assert first.successful_shards == second.successful_shards == ("bad.db", "main.db")


def test_successful_shard_ledger_must_remain_identity_bound(tmp_path: Path) -> None:
    job, request, _, _, _ = _fixture(tmp_path)
    job.run(request, lambda _: None, Event())
    (ledger,) = tuple((request.working_root / "index").glob("*/diagnostics.json"))
    document = json.loads(ledger.read_text("utf-8"))
    del document["successful_shards"]
    ledger.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "DIAGNOSTICS_MISSING"


def test_expected_account_switch_rejected_before_material_collection(tmp_path: Path) -> None:
    job, request, provider, _, discovery = _fixture(tmp_path)
    other_root = tmp_path / "other-account"
    other = replace(discovery, account_id="other-account", account_root=other_root,
                    db_storage=other_root / "db_storage")
    job._discover = lambda _: other
    bound = replace(request, expected_account_id=discovery.account_id,
                    expected_account_root=discovery.account_root)
    with pytest.raises(ExportJobError) as raised:
        job.run(bound, lambda _: None, Event())
    assert raised.value.code == "ACCOUNT_CHANGED"
    assert not provider.materials
    assert not request.snapshot_root.exists()


def test_expected_account_match_continues_normally(tmp_path: Path) -> None:
    job, request, provider, _, discovery = _fixture(tmp_path)
    bound = replace(request, expected_account_id=discovery.account_id,
                    expected_account_root=discovery.account_root)
    assert job.run(bound, lambda _: None, Event()).total_message_count == 3
    assert len(provider.materials) == 1


def test_gui_bound_account_switch_stops_real_job(tmp_path: Path) -> None:
    from wtx.gui import WizardController

    job, _, provider, _, discovery = _fixture(tmp_path)
    other_root = tmp_path / "other-account"
    job._discover = lambda _: replace(discovery, account_id="other-account",
                                      account_root=other_root,
                                      db_storage=other_root / "db_storage")
    inspected = replace(discovery, version="4.1.13.65")
    controller = WizardController(
        job, tmp_path / "output", inspector=lambda _: inspected
    )
    controller.scan()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    controller.state.next()
    controller.state.next()
    controller.start()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.state.diagnostic_code == "ACCOUNT_CHANGED"
    assert not provider.materials


def test_all_message_shards_failed_during_decode_stops(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path, bad_shard=True, corrupt_cipher=True)
    job._database_roles[DatabaseRole.MESSAGES] = ("bad.db",)
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "ALL_SHARDS_FAILED"
    assert any(item.code == "SHARD_DECODE_FAILED" for item in raised.value.diagnostics)
    assert not tuple(request.export_root.glob("run-*"))
    assert all(material.by_relative_path == {} for material in provider.materials)


def test_critical_database_decode_failure_stops_without_partial_delivery(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    with (storage / "main.db").open("r+b") as stream:
        stream.truncate(100)
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "TRUNCATED_PAGE"
    assert not tuple(request.export_root.glob("run-*"))
    assert all(material.by_relative_path == {} for material in provider.materials)


def test_cancel_clears_material_and_keeps_old_delivery(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path)
    job.run(request, lambda _: None, Event())
    old = job.last_delivery
    cancel = Event()
    def progress(event):
        if event.phase.value == "SNAPSHOT_READY":
            cancel.set()
    with pytest.raises(ExportJobError) as raised:
        job.run(request, progress, cancel)
    assert raised.value.code == "CANCELLED"
    assert old is not None and (old / "manifest.json").is_file()
    assert all(material.by_relative_path == {} for material in provider.materials)
    assert not tuple(request.export_root.glob(".staging-*"))


def test_valid_snapshot_reused_when_process_running_after_restart(tmp_path: Path) -> None:
    first, request, _, storage, discovery = _fixture(tmp_path)
    first.run(request, lambda _: None, Event())
    old_snapshot_hash = _hash(request.snapshot_root / "main.db")
    provider = Provider(("db_storage/main.db",))
    second = ExportJob(
        discover=lambda _request: discovery,
        access_provider=provider,
        snapshot_service=SnapshotService(process_names=lambda: ("weixin.exe",)),
        schema_adapter=_adapter(), cipher_parameters=CipherAdapter.parameters,
        database_roles={DatabaseRole.CONTACTS: ("main.db",), DatabaseRole.GROUP_MEMBERS: ("main.db",), DatabaseRole.MESSAGES: ("main.db",)},
        synthetic_fixture=True,
    )
    second.run(request, lambda _: None, Event())
    assert _hash(request.snapshot_root / "main.db") == old_snapshot_hash == _hash(storage / "main.db")
    assert second.last_delivery is not None


def test_changed_source_starts_new_snapshot_generation_and_keeps_old_delivery(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    first = job.run(request, lambda _: None, Event())
    assert first.total_message_count == 3
    old_delivery = job.last_delivery
    assert old_delivery is not None
    old_export_hash = _hash(old_delivery / "messages.json")
    old_snapshot_hash = _hash(request.snapshot_root / "main.db")
    _encrypted_database(storage / "main.db", message_rows=[
        ("m1", "alice", "alice", 1700000000, 1, 0, 0, "你好"),
        ("m2", "room@chatroom", "bob", 1700000001, 1, 0, 0, "群聊正文"),
        ("m3", "alice", "self", 1700000002, 1, 0, 1, "再见"),
        ("m4", "alice", "alice", 1700000003, 1, 0, 0, "新消息"),
    ])
    source_hash = _hash(storage / "main.db")
    assert source_hash != old_snapshot_hash
    second = job.run(request, lambda _: None, Event())
    assert second.total_message_count == 4
    assert job.last_delivery is not None and job.last_delivery != old_delivery
    assert _hash(old_delivery / "messages.json") == old_export_hash
    assert _hash(request.snapshot_root / "main.db") == old_snapshot_hash
    assert _hash(storage / "main.db") == source_hash
    assert job.last_snapshot is not None and job.last_snapshot != request.snapshot_root
    assert _hash(job.last_snapshot / "main.db") == source_hash
    assert verify_delivery(job.last_delivery / "manifest.json", snapshot_root=job.last_snapshot).ok
    assert verify_delivery(old_delivery / "manifest.json", snapshot_root=request.snapshot_root).ok
    new_snapshot = job.last_snapshot
    third = job.run(request, lambda _: None, Event())
    assert third.total_message_count == 4
    assert job.last_snapshot == new_snapshot


def test_wal_only_message_flows_into_all_exports(tmp_path: Path) -> None:
    job, request, _, storage, _ = _fixture(tmp_path, wal=True)
    before = {path.name: _hash(path) for path in storage.iterdir()}
    summary = job.run(request, lambda _: None, Event())
    assert summary.total_message_count == 4
    assert job.last_delivery is not None
    rows = json.loads((job.last_delivery / "messages.json").read_text("utf-8"))["messages"]
    assert rows[-1]["content"] == "仅在WAL"
    assert {path.name: _hash(path) for path in storage.iterdir()} == before


def test_manifest_failure_preserves_previous_verified_run_and_clears_material(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    job, request, provider, _, _ = _fixture(tmp_path)
    job.run(request, lambda _: None, Event())
    old = job.last_delivery
    assert old is not None
    def fail(*_args):
        raise ManifestError("synthetic manifest failure")
    monkeypatch.setattr("wtx.export_job.build_manifest", fail)
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "MANIFEST_FAILED"
    assert job.last_delivery == old
    assert verify_delivery(old / "manifest.json", snapshot_root=request.snapshot_root).ok
    assert len(tuple(request.export_root.glob("run-*"))) == 1
    assert not tuple(request.export_root.glob(".staging-*"))
    assert all(material.by_relative_path == {} for material in provider.materials)


def test_exception_during_decode_clears_material(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path)
    def fail(*_args):
        raise RuntimeError("synthetic decoder failure")
    job._decoder = fail
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "JOB_FAILED"
    assert provider.materials[0].by_relative_path == {}
    assert not tuple(request.export_root.glob("run-*"))


def test_source_change_after_export_is_not_published(tmp_path: Path) -> None:
    job, request, _, storage, _ = _fixture(tmp_path)
    def progress(event):
        if event.phase.value == "EXPORTED":
            (storage / "main.db").write_bytes(b"changed")
    with pytest.raises(ExportJobError) as raised:
        job.run(request, progress, Event())
    assert raised.value.code == "SOURCE_CHANGED"
    assert not tuple(request.export_root.glob("run-*"))
    assert not tuple(request.export_root.glob(".staging-*"))


def test_decoded_database_change_at_progress_boundary_is_not_published(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    source_hash = _hash(storage / "main.db")
    def progress(event):
        if event.phase.value == "DECODED":
            decoded = request.snapshot_root / ".decoded" / "main.db"
            with sqlite3.connect(decoded) as connection:
                connection.execute("UPDATE Msg_0a SET body='FORGED' WHERE msg_id='m1'")
    with pytest.raises(ExportJobError) as raised:
        job.run(request, progress, Event())
    assert raised.value.code == "DECODED_CHANGED"
    assert not tuple(request.export_root.glob("run-*"))
    assert _hash(storage / "main.db") == source_hash
    assert _hash(request.snapshot_root / "main.db") == source_hash
    assert all(material.by_relative_path == {} for material in provider.materials)


def test_normalized_index_change_at_parsed_boundary_is_not_published(tmp_path: Path) -> None:
    job, request, provider, storage, _ = _fixture(tmp_path)
    source_hash = _hash(storage / "main.db")
    def progress(event):
        if event.phase.value == "PARSED":
            indexes = tuple((request.working_root / "index").glob("*/normalized.sqlite3"))
            assert len(indexes) == 1
            with sqlite3.connect(indexes[0]) as connection:
                connection.execute("UPDATE messages SET content='FORGED' WHERE message_id='m1'")
    with pytest.raises(ExportJobError) as raised:
        job.run(request, progress, Event())
    assert raised.value.code == "INDEX_CHANGED"
    assert not tuple(request.export_root.glob("run-*"))
    assert _hash(storage / "main.db") == source_hash
    assert _hash(request.snapshot_root / "main.db") == source_hash
    assert all(material.by_relative_path == {} for material in provider.materials)


def test_cancel_after_exports_cleans_current_stage_only(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path)
    job.run(request, lambda _: None, Event())
    old = job.last_delivery
    cancel = Event()
    def progress(event):
        if event.phase.value == "EXPORTED":
            cancel.set()
    with pytest.raises(ExportJobError) as raised:
        job.run(request, progress, cancel)
    assert raised.value.code == "CANCELLED"
    assert not tuple(request.export_root.glob(".staging-*"))
    assert tuple(request.export_root.glob("run-*")) == (old,)
    assert all(material.by_relative_path == {} for material in provider.materials)


def test_failed_postpublication_verification_quarantines_new_run(tmp_path: Path) -> None:
    job, request, _, _, _ = _fixture(tmp_path)
    original = job._verify
    calls = 0
    def verify(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ExportJobError("VERIFICATION_FAILED")
        return original(*args)
    job._verify = verify
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "VERIFICATION_FAILED"
    assert not tuple(request.export_root.glob("run-*"))
    assert job.last_delivery is None


def test_ambiguous_account_stops_before_material_collection(tmp_path: Path) -> None:
    job, request, provider, _, _ = _fixture(tmp_path)
    from wtx.discovery import DiscoveryError
    job._discover = lambda _request: (_ for _ in ()).throw(DiscoveryError("AMBIGUOUS_ACCOUNT"))
    with pytest.raises(ExportJobError) as raised:
        job.run(request, lambda _: None, Event())
    assert raised.value.code == "AMBIGUOUS_ACCOUNT"
    assert provider.materials == []
