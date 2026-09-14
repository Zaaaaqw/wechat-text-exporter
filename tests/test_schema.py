from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3

import pytest

from wtx.schema import (
    AdapterProfileError,
    AmbiguousSchemaError,
    DatabaseRole,
    TableAdapter,
    TableShape,
    Wechat411363Adapter,
    Wechat411365Adapter,
    open_readonly_database,
    probe_tables,
    select_table,
)


def _create_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        '''
        CREATE TABLE Contact (guessed_name TEXT);
        CREATE TABLE "actual""contacts" (
            stable_id TEXT,
            nickname TEXT,
            remark TEXT,
            alias TEXT,
            deleted INTEGER
        );
        CREATE TABLE unrelated (stable_id TEXT);
        '''
    )
    connection.commit()
    connection.close()


def test_schema_records_are_immutable() -> None:
    shape = TableShape("contacts", ("stable_id",))
    profile = TableAdapter(
        DatabaseRole.CONTACTS,
        (("stable_id", "stable_id"),),
    )
    adapter = Wechat411363Adapter((profile,))

    with pytest.raises(FrozenInstanceError):
        shape.table_name = "changed"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        profile.role = DatabaseRole.MESSAGES  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        adapter.tables = ()  # type: ignore[misc]

    source_columns = ["stable_id"]
    copied_shape = TableShape("contacts", source_columns)  # type: ignore[arg-type]
    source_columns.append("mutable_surprise")
    assert copied_shape.columns == ("stable_id",)


def test_probe_selects_by_required_columns_and_quotes_identifier(tmp_path: Path) -> None:
    database = tmp_path / "contacts #.db"
    _create_database(database)
    profile = TableAdapter(
        DatabaseRole.CONTACTS,
        (
            ("stable_id", "stable_id"),
            ("nickname", "nickname"),
            ("remark", "remark"),
            ("alias", "alias"),
            ("deleted", "deleted"),
        ),
    )

    with open_readonly_database(database) as connection:
        shapes = probe_tables(connection)
        selected = select_table(shapes, profile)
        assert selected.table_name == 'actual"contacts'
        assert selected.columns == (
            "stable_id",
            "nickname",
            "remark",
            "alias",
            "deleted",
        )

        with pytest.raises(sqlite3.OperationalError):
            connection.execute("CREATE TABLE forbidden (value TEXT)")


def test_select_table_rejects_ambiguous_required_column_matches() -> None:
    profile = TableAdapter(
        DatabaseRole.CONTACTS,
        (("stable_id", "stable_id"),),
    )
    shapes = (
        TableShape("alpha", ("stable_id",)),
        TableShape("beta", ("stable_id", "nickname")),
    )

    with pytest.raises(AmbiguousSchemaError):
        select_table(shapes, profile)


def test_adapter_requires_explicit_unverified_411363_column_profile() -> None:
    profile = TableAdapter(
        DatabaseRole.CONTACTS,
        (("stable_id", "fixture_user_id"),),
    )
    adapter = Wechat411363Adapter((profile,))

    assert adapter.version == "4.1.13.63"
    assert adapter.real_database_verified is False
    assert adapter.table(DatabaseRole.CONTACTS) is profile


def test_adapter_version_is_fixed_to_exact_supported_release() -> None:
    with pytest.raises(TypeError):
        Wechat411363Adapter((), version="4.1.12.55")  # type: ignore[call-arg]


def test_readonly_connection_replaces_invalid_utf8_text(tmp_path: Path) -> None:
    database = tmp_path / "invalid-text.db"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE sample (value TEXT)")
    connection.execute("INSERT INTO sample VALUES (CAST(X'80' AS TEXT))")
    connection.commit()
    connection.close()

    with open_readonly_database(database) as readonly:
        assert readonly.execute("SELECT value FROM sample").fetchone()[0] == "\ufffd"


def test_411365_observed_profile_maps_only_metadata_confirmed_fields() -> None:
    adapter = Wechat411365Adapter.observed_metadata_profile()

    assert adapter.version == "4.1.13.65"
    assert adapter.real_database_verified is False
    assert adapter.message is None
    assert adapter.table(DatabaseRole.CONTACTS).columns == (
        ("stable_id", "username"),
        ("nickname", "nick_name"),
        ("remark", "remark"),
        ("alias", "alias"),
        ("deleted", "delete_flag"),
    )
    assert adapter.table(DatabaseRole.MESSAGES).columns == (
        ("message_id", "local_id"),
        ("stored_sender_id", "real_sender_id"),
        ("sent_at", "create_time"),
        ("message_type", "local_type"),
        ("message_content", "message_content"),
        ("compress_content", "compress_content"),
    )

    assert adapter.table(DatabaseRole.GROUP_MEMBERS).columns == (
        ("group_id", "room_id"),
        ("member_id", "member_id"),
    )


def test_411365_contact_profile_selects_exact_contact_table() -> None:
    profile = Wechat411365Adapter.observed_metadata_profile().table(
        DatabaseRole.CONTACTS
    )
    columns = (
        "id", "username", "alias", "delete_flag", "remark", "nick_name"
    )
    shapes = (
        TableShape("contact", columns),
        TableShape("contact_shadow", columns),
    )

    assert select_table(shapes, profile).table_name == "contact"


def test_411365_message_metadata_remains_fail_closed() -> None:
    adapter = Wechat411365Adapter.observed_metadata_profile()
    profile = adapter.table(DatabaseRole.MESSAGES)

    assert "conversation_id" not in profile.logical_columns
    assert "message_subtype" not in profile.logical_columns
    assert "direction" not in profile.logical_columns
    assert adapter.message_content_mode(1, 0) is None
    assert adapter.message_direction(0) is None


def test_411365_validated_profile_has_separate_evidence_flags() -> None:
    observed = Wechat411365Adapter.observed_metadata_profile()
    validated = Wechat411365Adapter.validated_profile()
    assert observed.real_database_verified is False
    assert observed.message_semantics_verified is False
    assert validated.tables == observed.tables
    assert validated.real_database_verified is True
    assert validated.message_semantics_verified is True
