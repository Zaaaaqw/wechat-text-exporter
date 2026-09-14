from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest
import zstandard

from wtx.contacts import Contact, ContactDirectory, GroupMember
from wtx.domain import ConversationType
from wtx.messages import (
    MAX_DECOMPRESSED_BYTES, MessageRowError, _content_411365,
    _record_411365, _sender_prefix_411365, iter_text_messages,
)
from wtx.schema import (
    DatabaseRole,
    TableAdapter,
    Wechat411363Adapter,
    Wechat411363MessageAdapter,
    Wechat411365Adapter,
)


MESSAGE_PROFILE = TableAdapter(
    DatabaseRole.MESSAGES,
    (
        ("message_id", "msg_id"),
        ("conversation_id", "talker"),
        ("sender_id", "sender"),
        ("sent_at", "create_time"),
        ("message_type", "type"),
        ("message_subtype", "subtype"),
        ("direction", "is_sender"),
        ("content", "body"),
    ),
)
ADAPTER = Wechat411363Adapter(
    (MESSAGE_PROFILE,),
    message=Wechat411363MessageAdapter(
        content_rules=(
            ("1", "0", "plain"),
            ("1", "49", "xml"),
            ("1", "100", "zstd"),
        ),
        direction_rules=(("0", "incoming"), ("1", "outgoing")),
        local_account_id="self",
    ),
)
CONTACTS = ContactDirectory.build(
    (
        Contact("alice", "艾丽丝"),
        Contact("bob", "鲍勃"),
        Contact("bob_user", "鲍勃"),
        Contact("room@chatroom", "项目群"),
        Contact("self", "我"),
    ),
    (
        GroupMember("room@chatroom", "bob", "群内小鲍"),
        GroupMember("room@chatroom", "bob_user", "群内小鲍"),
    ),
)


def _make_shard(path: Path, tables: dict[str, list[tuple[object, ...]]]) -> None:
    connection = sqlite3.connect(path)
    try:
        for table, rows in tables.items():
            connection.execute(
                f'CREATE TABLE "{table}" ('
                "msg_id TEXT, talker TEXT, sender TEXT, create_time INTEGER, "
                "type INTEGER, subtype INTEGER, is_sender INTEGER, body BLOB)"
            )
            connection.executemany(
                f'INSERT INTO "{table}" VALUES (?, ?, ?, ?, ?, ?, ?, ?)', rows
            )
        connection.commit()
    finally:
        connection.close()


def _row(
    message_id: str,
    conversation_id: str,
    sender_id: str,
    timestamp: object,
    message_type: int,
    subtype: int,
    content: object,
    direction: int = 0,
) -> tuple[object, ...]:
    return (
        message_id,
        conversation_id,
        sender_id,
        timestamp,
        message_type,
        subtype,
        direction,
        content,
    )


def _make_411365_shard(
    path: Path,
    conversations: list[tuple[int, str]],
    tables: dict[str, list[tuple[object, ...]]],
) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE Name2Id (user_name TEXT NOT NULL)")
        connection.executemany(
            "INSERT INTO Name2Id(rowid, user_name) VALUES (?, ?)", conversations
        )
        for conversation_id, rows in tables.items():
            digest = hashlib.md5(conversation_id.encode("utf-8")).hexdigest()
            table = f"Msg_{digest}"
            connection.execute(
                f'CREATE TABLE "{table}" ('
                "local_id INTEGER, local_type INTEGER, real_sender_id INTEGER, "
                "create_time INTEGER, message_content BLOB, compress_content BLOB)"
            )
            connection.executemany(
                f'INSERT INTO "{table}" VALUES (?, ?, ?, ?, ?, ?)', rows
            )
        connection.commit()
    finally:
        connection.close()


def test_411365_resolves_conversations_text_senders_and_timestamps(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "message_0.db"
    compressed = zstandard.ZstdCompressor().compress("bob_user:\n压缩正文".encode())
    message_compressed = zstandard.ZstdCompressor().compress(
        "message_content 压缩正文".encode()
    )
    gbk_compressed = zstandard.ZstdCompressor().compress("GBK 正文".encode("gbk"))
    _make_411365_shard(
        shard,
        [(7, "alice"), (8, "bob_user"), (9, "room@chatroom"), (99, " ")],
        {
            "alice": [
                (1, 1, 7, 1_700_000_000, "直接消息", None),
                (2, 3, 7, 1_700_000_001, "图片", None),
                (6, 1, 7, 1_700_000_005, message_compressed, None),
                (7, 1, 7, 1_700_000_006, gbk_compressed, None),
            ],
            "room@chatroom": [
                (3, 1, 7, 1_700_000_002_000, "bob_user:\n前缀优先", None),
                (4, 0x10001, 8, 1_700_000_003, "旧正文", compressed),
                (5, 1, 8, 1_700_000_004, "无前缀回退", None),
            ],
        },
    )

    result = iter_text_messages(
        [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
    )
    records = list(result.messages)

    assert len({record.message_id for record in records}) == 6
    assert all(record.message_id.startswith("w65:") for record in records)
    by_content = {record.content: record for record in records}
    assert by_content["直接消息"].conversation_id == "alice"
    assert by_content["直接消息"].sender_id == "alice"
    assert by_content["直接消息"].conversation_type is ConversationType.DIRECT
    assert by_content["message_content 压缩正文"].content == "message_content 压缩正文"
    assert by_content["GBK 正文"].content == "GBK 正文"
    assert (by_content["前缀优先"].sender_id, by_content["前缀优先"].content) == (
        "bob_user",
        "前缀优先",
    )
    assert (by_content["压缩正文"].sender_id, by_content["压缩正文"].content) == (
        "bob_user",
        "压缩正文",
    )
    assert (by_content["无前缀回退"].sender_id, by_content["无前缀回退"].content) == (
        "bob_user",
        "无前缀回退",
    )
    assert by_content["前缀优先"].conversation_id == "room@chatroom"
    assert by_content["前缀优先"].conversation_type is ConversationType.GROUP
    assert int(by_content["前缀优先"].sent_at.timestamp()) == 1_700_000_002
    assert result.diagnostics == []
    assert result.successful_shards == ["message_0.db"]


def test_411365_namespaces_table_local_ids_before_global_normalization(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "message_0.db"
    _make_411365_shard(
        shard,
        [(1, "alice"), (2, "room@chatroom")],
        {
            "alice": [(1, 1, 1, 1_700_000_000, "direct", None)],
            "room@chatroom": [(1, 1, 1, 1_700_000_001, "alice:\ngroup", None)],
        },
    )

    records = list(
        iter_text_messages(
            [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
        ).messages
    )

    assert {record.content for record in records} == {"direct", "group"}
    assert len({record.message_id for record in records}) == 2
    assert all(record.message_id.startswith("w65:") for record in records)


def test_411365_invalid_compressed_value_falls_back_to_message_content(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "message_0.db"
    _make_411365_shard(
        shard,
        [(1, "alice")],
        {"alice": [(1, 1, 1, 1_700_000_000, "保留正文", b"not-zstd")]},
    )

    result = iter_text_messages(
        [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
    )

    assert [(record.sender_id, record.content) for record in result.messages] == [
        ("alice", "保留正文")
    ]
    assert result.diagnostics == []


def test_411365_does_not_treat_plain_title_as_sender_prefix(tmp_path: Path) -> None:
    shard = tmp_path / "message_0.db"
    _make_411365_shard(
        shard,
        [(1, "alice")],
        {"alice": [(1, 1, 1, 1_700_000_000, "标题:\n正文", None)]},
    )

    records = list(
        iter_text_messages(
            [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
        ).messages
    )

    assert [(record.sender_id, record.content) for record in records] == [
        ("alice", "标题:\n正文")
    ]


def test_411365_requires_prefix_sender_to_exist_in_name2id(tmp_path: Path) -> None:
    shard = tmp_path / "message_0.db"
    _make_411365_shard(
        shard,
        [(1, "alice"), (2, "room@chatroom")],
        {
            "alice": [(1, 1, 1, 1_700_000_000, "note:\nbody", None)],
            "room@chatroom": [
                (2, 1, 1, 1_700_000_001, "title:\ngroup body", None)
            ],
        },
    )

    records = list(
        iter_text_messages(
            [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
        ).messages
    )

    assert {(record.sender_id, record.content) for record in records} == {
        ("alice", "note:\nbody"),
        ("alice", "title:\ngroup body"),
    }


def test_411365_content_fallbacks_and_invalid_rows_are_bounded() -> None:
    damaged = b"\x28\xb5\x2f\xfdbroken"
    assert _content_411365("fallback", damaged) == "fallback"
    assert _content_411365(damaged, None) is None
    assert _content_411365(None, b"plain compressed column") == (
        "plain compressed column"
    )
    assert _content_411365(None, None) is None
    assert _sender_prefix_411365("plain body") == (None, "plain body")
    assert _record_411365(
        (1, 1, 1_700_000_000, 1, "alice:\n", None),
        "room@chatroom", {1: "alice"}, CONTACTS,
    ) is None
    assert _record_411365(
        (1, 1, 1_700_000_000, 3, "image", None),
        "alice", {1: "alice"}, CONTACTS,
    ) is None
    assert _record_411365(
        (1, 1, 1_700_000_000, 1, None, None),
        "alice", {1: "alice"}, CONTACTS,
    ) is None
    with pytest.raises(MessageRowError) as invalid_type:
        _record_411365(
            (1, 1, 1_700_000_000, "bad", "body", None),
            "alice", {1: "alice"}, CONTACTS,
        )
    assert invalid_type.value.detail == "INVALID_MESSAGE_TYPE"
    with pytest.raises(MessageRowError) as missing_sender:
        _record_411365(
            (1, "bad", 1_700_000_000, 1, "body", None),
            "alice", {}, CONTACTS,
        )
    assert missing_sender.value.detail == "MISSING_SENDER"


def test_411365_unmapped_table_is_diagnostic_not_a_guessed_conversation(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "message_0.db"
    _make_411365_shard(
        shard, [(1, "alice")],
        {"bob_user": [(1, 1, 1, 1_700_000_000, "body", None)]},
    )
    result = iter_text_messages(
        [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
    )
    assert list(result.messages) == []
    assert [(item.code, item.detail) for item in result.diagnostics] == [
        ("TABLE_UNMAPPED", "CONVERSATION_MAPPING_MISSING")
    ]


def test_411365_empty_name_mapping_fails_the_shard_closed(tmp_path: Path) -> None:
    shard = tmp_path / "message_0.db"
    connection = sqlite3.connect(shard)
    digest = hashlib.md5(b"alice").hexdigest()
    connection.execute("CREATE TABLE Name2Id (user_name TEXT NOT NULL)")
    connection.execute(
        f'CREATE TABLE "Msg_{digest}" ('
        "local_id INTEGER, local_type INTEGER, real_sender_id INTEGER, "
        "create_time INTEGER, message_content BLOB, compress_content BLOB)"
    )
    connection.commit()
    connection.close()
    result = iter_text_messages(
        [shard], CONTACTS, Wechat411365Adapter.observed_metadata_profile()
    )
    assert list(result.messages) == []
    assert result.diagnostics[0].code == "SCHEMA_UNSUPPORTED"


def test_parses_all_message_tables_and_skips_invalid_rows_and_corrupt_shard(
    tmp_path: Path,
) -> None:
    shard_a = tmp_path / "message_0.db"
    shard_b = tmp_path / "message_1.db"
    shard_c = tmp_path / "message_2.db"
    corrupt = tmp_path / "message_bad.db"
    compressed = zstandard.ZstdCompressor().compress("压缩正文".encode())
    _make_shard(
        shard_a,
        {
            "Msg_0a": [
                _row("m1", "alice", "alice", 1_700_000_000, 1, 0, " 你好\r\n世界 "),
                _row(
                    "m2",
                    "room@chatroom",
                    "",
                    1_700_000_001_000,
                    1,
                    0,
                    "bob:\n群聊正文",
                ),
                _row("image", "alice", "alice", 1_700_000_002, 3, 0, "image"),
            ],
            "Msg_0b": [
                _row(
                    "m3",
                    "alice",
                    "alice",
                    1_700_000_003,
                    1,
                    49,
                    "<msg><text>XML 正文</text></msg>",
                ),
                _row("empty", "alice", "alice", 1_700_000_004, 1, 0, ""),
            ],
        },
    )
    _make_shard(
        shard_b,
        {
            "Msg_1a": [
                _row("m4", "alice", "alice", 1_700_000_005, 1, 100, compressed),
                _row("m5", "alice", "alice", 1_700_000_006, 1, 0, "😀🎉"),
                _row("m1", "alice", "alice", 1_700_000_000, 1, 0, "duplicate"),
            ]
        },
    )
    _make_shard(
        shard_c,
        {
            "NotAMessageTable": [
                _row("decoy", "alice", "alice", 1_700_000_007, 1, 0, "decoy")
            ],
            "Msg_2f": [
                _row("m6", "unknown", "unknown", 1_700_000_008, 1, 0, "UTF-8: 雪"),
            ],
        },
    )
    corrupt.write_bytes(b"not sqlite")

    result = iter_text_messages(
        [corrupt, shard_c, shard_b, shard_a], CONTACTS, ADAPTER
    )
    records = list(result.messages)

    assert [record.message_id for record in records] == [
        "m1",
        "m2",
        "m3",
        "m1",
        "m4",
        "m5",
        "m6",
    ]
    assert records[0].content == " 你好\n世界 "
    assert records[0].conversation_name == "艾丽丝"
    assert records[0].conversation_type is ConversationType.DIRECT
    assert records[1].content == "群聊正文"
    assert records[1].sender_id == "bob"
    assert records[1].sender_name == "群内小鲍"
    assert records[1].conversation_name == "项目群"
    assert records[1].conversation_type is ConversationType.GROUP
    assert records[2].content == "XML 正文"
    assert records[3].content == "duplicate"
    assert records[4].content == "压缩正文"
    assert records[5].content == "😀🎉"
    assert records[6].sender_name == "unknown"
    assert all(record.sent_at.isoformat().endswith("+08:00") for record in records)
    assert int(records[1].sent_at.timestamp()) == 1_700_000_001
    assert [(item.relative_path, item.code) for item in result.diagnostics] == [
        ("message_bad.db", "SHARD_UNREADABLE")
    ]


def test_diagnostics_are_populated_as_lazy_iterator_advances(tmp_path: Path) -> None:
    corrupt = tmp_path / "bad.db"
    good = tmp_path / "good.db"
    corrupt.write_bytes(b"broken")
    _make_shard(good, {"Msg_ab": [_row("ok", "alice", "alice", 1, 1, 0, "ok")]})

    result = iter_text_messages([corrupt, good], CONTACTS, ADAPTER)
    assert result.diagnostics == []
    assert [record.message_id for record in result.messages] == ["ok"]
    assert len(result.diagnostics) == 1


def test_empty_valid_shard_counts_as_success_but_bad_schema_does_not(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    bad = tmp_path / "bad.db"
    _make_shard(empty, {"Msg_0a": []})
    _make_shard(bad, {"Other": []})
    result = iter_text_messages([empty, bad], CONTACTS, ADAPTER)
    assert list(result.messages) == []
    assert result.successful_shards == ["empty.db"]
    assert [(item.relative_path, item.code) for item in result.diagnostics] == [
        ("bad.db", "SCHEMA_UNSUPPORTED")
    ]


def test_oversized_decompressed_field_isolated_to_its_shard(tmp_path: Path) -> None:
    oversized = tmp_path / "oversized.db"
    good = tmp_path / "good.db"
    compressed = zstandard.ZstdCompressor().compress(
        b"x" * (MAX_DECOMPRESSED_BYTES + 1)
    )
    _make_shard(
        oversized,
        {"Msg_aa": [_row("large", "alice", "alice", 1, 1, 100, compressed)]},
    )
    _make_shard(good, {"Msg_bb": [_row("ok", "alice", "alice", 2, 1, 0, "ok")]})

    result = iter_text_messages([oversized, good], CONTACTS, ADAPTER)

    assert [record.message_id for record in result.messages] == ["ok"]
    assert [(item.relative_path, item.code) for item in result.diagnostics] == [
        ("oversized.db", "FIELD_TOO_LARGE")
    ]


def test_rows_are_fetched_in_batches_of_1000(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shard = tmp_path / "batch.db"
    _make_shard(shard, {"Msg_aa": [_row("one", "alice", "alice", 1, 1, 0, "one")]})
    import wtx.messages as messages

    original_open = messages.open_readonly_database
    fetch_sizes: list[int] = []

    class CursorProxy:
        def __init__(self, cursor: sqlite3.Cursor):
            self.cursor = cursor

        def fetchmany(self, size: int):
            fetch_sizes.append(size)
            return self.cursor.fetchmany(size)

        def fetchall(self):
            return self.cursor.fetchall()

        def close(self) -> None:
            self.cursor.close()

    class ConnectionProxy:
        def __init__(self, connection: sqlite3.Connection):
            self.connection = connection

        def execute(self, query: str):
            cursor = self.connection.execute(query)
            return CursorProxy(cursor) if query.startswith("SELECT ") else cursor

        def close(self) -> None:
            self.connection.close()

    monkeypatch.setattr(
        messages,
        "open_readonly_database",
        lambda path: ConnectionProxy(original_open(path)),
    )

    assert list(iter_text_messages([shard], CONTACTS, ADAPTER).messages)
    assert fetch_sizes and set(fetch_sizes) == {1000}


def test_closing_iterator_closes_active_database_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shard = tmp_path / "close.db"
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row("one", "alice", "alice", 1, 1, 0, "one"),
                _row("two", "alice", "alice", 2, 1, 0, "two"),
            ]
        },
    )
    import wtx.messages as messages

    original_open = messages.open_readonly_database
    closed: list[bool] = []

    class ConnectionProxy:
        def __init__(self, connection: sqlite3.Connection):
            self.connection = connection

        def execute(self, query: str):
            return self.connection.execute(query)

        def close(self) -> None:
            closed.append(True)
            self.connection.close()

    monkeypatch.setattr(
        messages,
        "open_readonly_database",
        lambda path: ConnectionProxy(original_open(path)),
    )
    iterator = iter_text_messages([shard], CONTACTS, ADAPTER).messages
    assert next(iterator).message_id == "one"
    iterator.close()  # type: ignore[attr-defined]

    assert closed == [True]


def test_missing_message_rules_produces_adapter_diagnostic(tmp_path: Path) -> None:
    shard = tmp_path / "missing-rules.db"
    _make_shard(shard, {"Msg_aa": [_row("one", "alice", "alice", 1, 1, 0, "one")]})
    unverified = Wechat411363Adapter((MESSAGE_PROFILE,))

    result = iter_text_messages([shard], CONTACTS, unverified)

    assert list(result.messages) == []
    assert result.diagnostics[0].code == "ADAPTER_UNVERIFIED"


def test_streams_empty_message_id_for_task9_fingerprint_dedup(tmp_path: Path) -> None:
    shard = tmp_path / "empty-id.db"
    _make_shard(
        shard,
        {"Msg_aa": [_row("", "alice", "alice", 1, 1, 0, "keep me")]},
    )

    records = list(iter_text_messages([shard], CONTACTS, ADAPTER).messages)

    assert [(record.message_id, record.content) for record in records] == [
        ("", "keep me")
    ]


def test_sql_null_content_is_not_exported_as_text(tmp_path: Path) -> None:
    shard = tmp_path / "null.db"
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row("null", "alice", "alice", 1, 1, 0, None),
                _row("valid", "alice", "alice", 2, 1, 0, "valid"),
            ]
        },
    )

    records = list(iter_text_messages([shard], CONTACTS, ADAPTER).messages)

    assert [(record.message_id, record.content) for record in records] == [
        ("valid", "valid")
    ]


def test_group_sender_prefix_is_removed_before_xml_decode(tmp_path: Path) -> None:
    shard = tmp_path / "group-xml.db"
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row(
                    "xml-group",
                    "room@chatroom",
                    "",
                    1,
                    1,
                    49,
                    "bob:\r\n<msg><text> 群 XML </text></msg>",
                )
            ]
        },
    )

    records = list(iter_text_messages([shard], CONTACTS, ADAPTER).messages)

    assert [(record.sender_id, record.sender_name, record.content) for record in records] == [
        ("bob", "群内小鲍", " 群 XML ")
    ]


def test_rejects_xml_entities_before_parsing_and_continues_same_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shard = tmp_path / "entity.db"
    entity_xml = (
        "  <!DoCtYpE msg ["
        '<!ENTITY a "1234567890">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
        '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">'
        "]><msg><text>&c;</text></msg>"
    )
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row("entity", "alice", "alice", 1, 1, 49, entity_xml),
                _row(
                    "entity-utf16",
                    "alice",
                    "alice",
                    2,
                    1,
                    49,
                    entity_xml.encode("utf-16"),
                ),
                _row(
                    "entity-utf32",
                    "alice",
                    "alice",
                    3,
                    1,
                    49,
                    entity_xml.encode("utf-32"),
                ),
                _row("valid", "alice", "alice", 4, 1, 0, "after"),
            ]
        },
    )
    import wtx.messages as messages

    original_parse = messages.ElementTree.fromstring
    parsed_payloads: list[bytes] = []

    def track_parse(payload: bytes):
        parsed_payloads.append(payload)
        return original_parse(payload)

    monkeypatch.setattr(messages.ElementTree, "fromstring", track_parse)
    result = iter_text_messages([shard], CONTACTS, ADAPTER)

    assert [(record.message_id, record.content) for record in result.messages] == [
        ("valid", "after")
    ]
    assert parsed_payloads == []
    assert [(item.code, item.detail) for item in result.diagnostics] == [
        ("ROW_INVALID", "INVALID_XML"),
        ("ROW_INVALID", "INVALID_XML"),
        ("ROW_INVALID", "INVALID_XML"),
    ]


def test_xml_declaration_literals_in_cdata_and_comments_are_allowed(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "xml-literals.db"
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row(
                    "cdata",
                    "alice",
                    "alice",
                    1,
                    1,
                    49,
                    "<msg><text><![CDATA[literal <!DOCTYPE and <!ENTITY]]>"
                    "</text></msg>",
                ),
                _row(
                    "comment",
                    "alice",
                    "alice",
                    2,
                    1,
                    49,
                    "<msg><!-- <!DOCTYPE harmless> --><text>comment-safe</text></msg>",
                ),
            ]
        },
    )

    result = iter_text_messages([shard], CONTACTS, ADAPTER)

    assert [(record.message_id, record.content) for record in result.messages] == [
        ("cdata", "literal <!DOCTYPE and <!ENTITY"),
        ("comment", "comment-safe"),
    ]
    assert result.diagnostics == []


def test_invalid_second_and_millisecond_timestamps_continue_same_shard(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "timestamps.db"
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row(
                    "bad-seconds",
                    "alice",
                    "alice",
                    "-62135596801",
                    1,
                    0,
                    "bad",
                ),
                _row(
                    "bad-millis",
                    "alice",
                    "alice",
                    "253402300800000",
                    1,
                    0,
                    "bad",
                ),
                _row("valid", "alice", "alice", 1_700_000_000, 1, 0, "after"),
            ]
        },
    )

    result = iter_text_messages([shard], CONTACTS, ADAPTER)

    assert [(record.message_id, record.content) for record in result.messages] == [
        ("valid", "after")
    ]
    assert [(item.code, item.detail) for item in result.diagnostics] == [
        ("ROW_INVALID", "INVALID_TIMESTAMP"),
        ("ROW_INVALID", "INVALID_TIMESTAMP"),
    ]


def test_sender_requires_direction_evidence_and_outgoing_uses_local_account(
    tmp_path: Path,
) -> None:
    shard = tmp_path / "senders.db"
    _make_shard(
        shard,
        {
            "Msg_aa": [
                _row("direct-missing", "alice", "", 1, 1, 0, "missing"),
                _row("group-missing", "room@chatroom", "", 2, 1, 0, "missing"),
                _row(
                    "outgoing",
                    "alice",
                    "",
                    3,
                    1,
                    0,
                    "sent",
                    direction=1,
                ),
                _row(
                    "outgoing-group",
                    "room@chatroom",
                    "",
                    4,
                    1,
                    0,
                    "bob:\nthis is intentional text",
                    direction=1,
                ),
            ]
        },
    )

    result = iter_text_messages([shard], CONTACTS, ADAPTER)
    records = list(result.messages)

    assert [
        (record.message_id, record.sender_id, record.sender_name)
        for record in records
    ] == [
        ("outgoing", "self", "我"),
        ("outgoing-group", "self", "我"),
    ]
    assert records[1].content == "bob:\nthis is intentional text"
    assert [(item.code, item.detail) for item in result.diagnostics] == [
        ("ROW_INVALID", "MISSING_SENDER"),
        ("ROW_INVALID", "MISSING_SENDER"),
    ]
