from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3
from types import MappingProxyType

import pytest

from wtx.contacts import (
    MAX_TEXT_BYTES,
    Contact,
    ContactDirectory,
    GroupMember,
    OversizedFieldError,
    load_contact_directory,
)
from wtx.schema import (
    DatabaseRole,
    TableAdapter,
    Wechat411363Adapter,
    Wechat411365Adapter,
)


CONTACT_PROFILE = TableAdapter(
    DatabaseRole.CONTACTS,
    (
        ("stable_id", "user_id"),
        ("nickname", "nick"),
        ("remark", "note"),
        ("alias", "handle"),
        ("deleted", "is_deleted"),
    ),
)
MEMBER_PROFILE = TableAdapter(
    DatabaseRole.GROUP_MEMBERS,
    (
        ("group_id", "room_id"),
        ("member_id", "user_id"),
        ("display_name", "room_name"),
    ),
)
ADAPTER = Wechat411363Adapter((CONTACT_PROFILE, MEMBER_PROFILE))


def _fixture_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE decoy_contacts (user_id TEXT, nick TEXT);
        CREATE TABLE people (
            user_id TEXT,
            nick TEXT,
            note TEXT,
            handle TEXT,
            is_deleted INTEGER
        );
        CREATE TABLE room_rows (
            room_id TEXT,
            user_id TEXT,
            room_name TEXT
        );
        """
    )
    connection.executemany(
        "INSERT INTO people VALUES (?, ?, ?, ?, ?)",
        [
            ("remark-user", "Nickname", "Remark", "alias-a", 0),
            ("nickname-user", "Nickname", "", "alias-b", 0),
            ("alias-user", "", "   ", "alias-c", 0),
            ("fallback-user", None, "", "", 0),
            ("deleted-user", "Former friend", "", "", 1),
            ("active-string-zero", "Active", "", "", "0"),
            ("room@chatroom", "Study group", "", "", 0),
        ],
    )
    connection.executemany(
        "INSERT INTO room_rows VALUES (?, ?, ?)",
        [
            ("room@chatroom", "nickname-user", "Room Nick"),
            ("room@chatroom", "nickname-user", "Room Nick"),
            ("room@chatroom", "missing-user", ""),
            ("room@chatroom", "alias-user", ""),
        ],
    )
    connection.commit()
    connection.close()


def test_contact_records_are_immutable_and_display_priority() -> None:
    contact = Contact("id", nickname="Nick", remark="Remark", alias="Alias")

    assert contact.display_name == "Remark"
    assert Contact("id", nickname="Nick", alias="Alias").display_name == "Nick"
    assert Contact("id", alias="Alias").display_name == "Alias"
    assert Contact("id", nickname=" ", remark="", alias="").display_name == "id"
    assert Contact("id", deleted="0").deleted is False  # type: ignore[arg-type]
    for value in (b"0", bytearray(b"00"), memoryview(b"-0"), "false", "off"):
        assert Contact("id", deleted=value).deleted is False  # type: ignore[arg-type]
    for value in (b"2", bytearray(b"-3"), memoryview(b"true"), "unknown"):
        assert Contact("id", deleted=value).deleted is True  # type: ignore[arg-type]
    with pytest.raises(FrozenInstanceError):
        contact.nickname = "changed"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        GroupMember("room@chatroom", "id").member_id = "changed"  # type: ignore[misc]


def test_loads_contacts_groups_deduplicates_and_resolves_missing_member(
    tmp_path: Path,
) -> None:
    database = tmp_path / "decoded.db"
    _fixture_database(database)

    directory = load_contact_directory(
        {
            DatabaseRole.CONTACTS: database,
            DatabaseRole.GROUP_MEMBERS: database,
        },
        ADAPTER,
    )

    assert isinstance(directory, ContactDirectory)
    assert [contact.stable_id for contact in directory.contacts] == [
        "active-string-zero",
        "alias-user",
        "deleted-user",
        "fallback-user",
        "nickname-user",
        "remark-user",
        "room@chatroom",
    ]
    assert directory.contact("deleted-user").deleted is True
    assert directory.contact("active-string-zero").deleted is False
    assert directory.contact("room@chatroom").is_group is True
    assert directory.display_name("remark-user") == "Remark"
    assert directory.display_name("fallback-user") == "fallback-user"
    assert directory.display_name("nickname-user", "room@chatroom") == "Room Nick"
    assert directory.display_name("alias-user", "room@chatroom") == "alias-c"
    assert directory.display_name("missing-user", "room@chatroom") == "missing-user"
    assert directory.member_ids("room@chatroom") == (
        "alias-user",
        "missing-user",
        "nickname-user",
    )
    assert len(directory.group_members) == 3


def test_group_member_deduplication_is_order_independent() -> None:
    contacts = (Contact("known", nickname="Known"),)
    first = ContactDirectory.build(
        contacts,
        (
            GroupMember("g@chatroom", "known", "Zulu"),
            GroupMember("g@chatroom", "known", "Alpha"),
            GroupMember("g@chatroom", "missing", ""),
        ),
    )
    second = ContactDirectory.build(
        reversed(contacts),
        (
            GroupMember("g@chatroom", "missing", ""),
            GroupMember("g@chatroom", "known", "Alpha"),
            GroupMember("g@chatroom", "known", "Zulu"),
        ),
    )

    assert first == second
    assert first.display_name("known", "g@chatroom") == "Alpha"


def test_directory_uses_read_only_indexes_without_scanning_public_tuples() -> None:
    directory = ContactDirectory.build(
        (Contact(f"user-{index}", nickname=f"User {index}") for index in range(5000)),
        (
            GroupMember("g@chatroom", f"user-{index}", f"Member {index}")
            for index in range(5000)
        ),
    )

    assert isinstance(directory._contact_index, MappingProxyType)
    assert isinstance(directory._group_member_index, MappingProxyType)
    with pytest.raises(TypeError):
        directory._contact_index["extra"] = Contact("extra")  # type: ignore[index]

    class ExplodingTuple(tuple):
        def __iter__(self):
            raise AssertionError("lookup scanned the public tuple")

    object.__setattr__(directory, "contacts", ExplodingTuple(directory.contacts))
    object.__setattr__(
        directory, "group_members", ExplodingTuple(directory.group_members)
    )
    assert directory.contact("user-4999").display_name == "User 4999"
    assert directory.display_name("user-4999", "g@chatroom") == "Member 4999"


def test_oversized_contact_field_fails_with_stable_error(tmp_path: Path) -> None:
    database = tmp_path / "oversized.db"
    connection = sqlite3.connect(database)
    connection.execute(
        "CREATE TABLE people ("
        "user_id TEXT, nick BLOB, note TEXT, handle TEXT, is_deleted INTEGER)"
    )
    connection.execute(
        "INSERT INTO people VALUES (?, ?, ?, ?, ?)",
        ("oversized", b"x" * (MAX_TEXT_BYTES + 1), "", "", 0),
    )
    connection.commit()
    connection.close()

    with pytest.raises(OversizedFieldError, match="nickname exceeds 16 MiB"):
        load_contact_directory({DatabaseRole.CONTACTS: database}, ADAPTER)


def test_contact_rows_are_fetched_in_bounded_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "batched.db"
    _fixture_database(database)
    original_connect = sqlite3.connect
    fetch_sizes: list[int] = []

    class CursorProxy:
        def __init__(self, cursor):
            self._cursor = cursor

        def fetchmany(self, size):
            fetch_sizes.append(size)
            return self._cursor.fetchmany(size)

        def __getattr__(self, name):
            if name == "fetchall":
                raise AssertionError("application rows must not use fetchall")
            return getattr(self._cursor, name)

    class ConnectionProxy:
        def __init__(self, connection):
            self._connection = connection

        def execute(self, sql):
            cursor = self._connection.execute(sql)
            if sql.startswith("SELECT ") and "sqlite_master" not in sql:
                return CursorProxy(cursor)
            return cursor

        def close(self):
            self._connection.close()

    def tracked_connect(*args, **kwargs):
        return ConnectionProxy(original_connect(*args, **kwargs))

    monkeypatch.setattr(sqlite3, "connect", tracked_connect)
    directory = load_contact_directory(
        {
            DatabaseRole.CONTACTS: database,
            DatabaseRole.GROUP_MEMBERS: database,
        },
        ADAPTER,
    )

    assert directory.contacts
    assert directory.group_members
    assert fetch_sizes and set(fetch_sizes) == {1000}


def test_rejects_empty_stable_identifiers() -> None:
    with pytest.raises(ValueError):
        Contact(" ")
    with pytest.raises(ValueError):
        GroupMember("room@chatroom", "")


def test_411365_loads_exact_contact_fields_and_two_column_group_members(
    tmp_path: Path,
) -> None:
    database = tmp_path / "decoded-411365.db"
    connection = sqlite3.connect(database)
    connection.executescript(
        """
        CREATE TABLE contact (
            username TEXT,
            nick_name TEXT,
            remark TEXT,
            alias TEXT,
            delete_flag INTEGER
        );
        CREATE TABLE contact_decoy (
            username TEXT,
            nick_name TEXT,
            remark TEXT,
            alias TEXT,
            delete_flag INTEGER
        );
        CREATE TABLE room_member (room_id TEXT, member_id TEXT);
        """
    )
    connection.executemany(
        "INSERT INTO contact VALUES (?, ?, ?, ?, ?)",
        [
            ("member-a", "Global Nick", "Global Remark", "global-alias", 0),
            ("group@chatroom", "Group Name", "", "", 0),
        ],
    )
    connection.execute(
        "INSERT INTO contact_decoy VALUES (?, ?, ?, ?, ?)",
        ("decoy", "Wrong", "", "", 0),
    )
    connection.executemany(
        "INSERT INTO room_member VALUES (?, ?)",
        [
            ("group@chatroom", "member-a"),
            ("group@chatroom", "unknown-member"),
            ("group@chatroom", "member-a"),
        ],
    )
    connection.commit()
    connection.close()

    adapter = Wechat411365Adapter(
        (
            TableAdapter(
                DatabaseRole.CONTACTS,
                (
                    ("stable_id", "username"),
                    ("nickname", "nick_name"),
                    ("remark", "remark"),
                    ("alias", "alias"),
                    ("deleted", "delete_flag"),
                ),
                table_name="contact",
            ),
            TableAdapter(
                DatabaseRole.GROUP_MEMBERS,
                (("group_id", "room_id"), ("member_id", "member_id")),
                table_name="room_member",
            ),
        )
    )

    directory = load_contact_directory(
        {
            DatabaseRole.CONTACTS: database,
            DatabaseRole.GROUP_MEMBERS: database,
        },
        adapter,
    )

    assert [contact.stable_id for contact in directory.contacts] == [
        "group@chatroom",
        "member-a",
    ]
    assert directory.group_members == (
        GroupMember("group@chatroom", "member-a", ""),
        GroupMember("group@chatroom", "unknown-member", ""),
    )
    assert directory.display_name("member-a", "group@chatroom") == "Global Remark"
    assert (
        directory.display_name("unknown-member", "group@chatroom")
        == "unknown-member"
    )
