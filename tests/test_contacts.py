from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3

import pytest

from wtx.contacts import Contact, ContactDirectory, GroupMember, load_contact_directory
from wtx.schema import DatabaseRole, TableAdapter, Wechat411363Adapter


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


def test_rejects_empty_stable_identifiers() -> None:
    with pytest.raises(ValueError):
        Contact(" ")
    with pytest.raises(ValueError):
        GroupMember("room@chatroom", "")
