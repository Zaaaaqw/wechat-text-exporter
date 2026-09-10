from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3

import pytest

from wtx.schema import (
    AmbiguousSchemaError,
    DatabaseRole,
    TableAdapter,
    TableShape,
    Wechat411363Adapter,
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
