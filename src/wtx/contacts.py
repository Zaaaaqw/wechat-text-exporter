"""Contact and group-member parsing from decoded immutable snapshots."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping, Tuple

from .schema import (
    AdapterProfileError,
    DatabaseRole,
    TableAdapter,
    Wechat411363Adapter,
    open_readonly_database,
    probe_tables,
    quote_identifier,
    select_table,
)


def _required_text(value: object, field: str) -> str:
    text = _text(value).strip()
    if not text:
        raise ValueError(f"{field} must be non-empty")
    return text


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _flag(value: object) -> bool:
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"", "0", "false", "no", "off"}:
            return False
        if normalized in {"1", "true", "yes", "on"}:
            return True
    return bool(value)


@dataclass(frozen=True)
class Contact:
    stable_id: str
    nickname: str = ""
    remark: str = ""
    alias: str = ""
    deleted: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "stable_id", _required_text(self.stable_id, "stable_id"))
        object.__setattr__(self, "nickname", _text(self.nickname).strip())
        object.__setattr__(self, "remark", _text(self.remark).strip())
        object.__setattr__(self, "alias", _text(self.alias).strip())
        object.__setattr__(self, "deleted", _flag(self.deleted))

    @property
    def display_name(self) -> str:
        return self.remark or self.nickname or self.alias or self.stable_id

    @property
    def is_group(self) -> bool:
        return self.stable_id.endswith("@chatroom")


@dataclass(frozen=True)
class GroupMember:
    group_id: str
    member_id: str
    display_name: str = ""

    def __post_init__(self) -> None:
        group_id = _required_text(self.group_id, "group_id")
        if not group_id.endswith("@chatroom"):
            raise ValueError("group_id must end in @chatroom")
        object.__setattr__(self, "group_id", group_id)
        object.__setattr__(self, "member_id", _required_text(self.member_id, "member_id"))
        object.__setattr__(self, "display_name", _text(self.display_name).strip())


def _contact_choice(contact: Contact) -> tuple[object, ...]:
    return (
        contact.deleted,
        not bool(contact.remark),
        not bool(contact.nickname),
        not bool(contact.alias),
        contact.remark,
        contact.nickname,
        contact.alias,
    )


def _member_choice(member: GroupMember) -> tuple[object, ...]:
    return (not bool(member.display_name), member.display_name)


@dataclass(frozen=True)
class ContactDirectory:
    contacts: Tuple[Contact, ...]
    group_members: Tuple[GroupMember, ...]

    @classmethod
    def build(
        cls,
        contacts: Iterable[Contact],
        group_members: Iterable[GroupMember],
    ) -> "ContactDirectory":
        contact_by_id: dict[str, Contact] = {}
        for contact in contacts:
            current = contact_by_id.get(contact.stable_id)
            if current is None or _contact_choice(contact) < _contact_choice(current):
                contact_by_id[contact.stable_id] = contact

        member_by_key: dict[tuple[str, str], GroupMember] = {}
        for member in group_members:
            key = (member.group_id, member.member_id)
            current = member_by_key.get(key)
            if current is None or _member_choice(member) < _member_choice(current):
                member_by_key[key] = member

        return cls(
            tuple(contact_by_id[key] for key in sorted(contact_by_id)),
            tuple(member_by_key[key] for key in sorted(member_by_key)),
        )

    def contact(self, stable_id: str) -> Contact | None:
        return next(
            (contact for contact in self.contacts if contact.stable_id == stable_id),
            None,
        )

    def display_name(self, stable_id: str, group_id: str | None = None) -> str:
        if group_id is not None:
            member = next(
                (
                    member
                    for member in self.group_members
                    if member.group_id == group_id and member.member_id == stable_id
                ),
                None,
            )
            if member is not None and member.display_name:
                return member.display_name
        contact = self.contact(stable_id)
        return contact.display_name if contact is not None else stable_id

    def member_ids(self, group_id: str) -> Tuple[str, ...]:
        return tuple(
            member.member_id
            for member in self.group_members
            if member.group_id == group_id
        )


def _require_logical_columns(
    profile: TableAdapter, expected: Tuple[str, ...]
) -> None:
    if profile.logical_columns != expected:
        raise AdapterProfileError(
            f"{profile.role.value} profile must map logical columns {expected!r} in order"
        )


def _rows(path: Path, profile: TableAdapter) -> list[tuple[object, ...]]:
    with closing(open_readonly_database(path)) as connection:
        shape = select_table(probe_tables(connection), profile)
        resolved = profile.resolved_columns(shape)
        selected = tuple(resolved[logical] for logical in profile.logical_columns)
        select_list = ", ".join(quote_identifier(column) for column in selected)
        table = quote_identifier(shape.table_name)
        order = ", ".join(quote_identifier(column) for column in selected)
        # Identifiers come only from the accepted schema/profile intersection.
        query = f"SELECT {select_list} FROM {table} ORDER BY {order}"
        return connection.execute(query).fetchall()


def _load_contacts(path: Path, profile: TableAdapter) -> Tuple[Contact, ...]:
    expected = ("stable_id", "nickname", "remark", "alias", "deleted")
    _require_logical_columns(profile, expected)
    contacts = []
    for stable_id, nickname, remark, alias, deleted in _rows(path, profile):
        if not _text(stable_id).strip():
            continue
        contacts.append(
            Contact(stable_id, nickname, remark, alias, deleted)
        )
    return tuple(contacts)


def _load_group_members(path: Path, profile: TableAdapter) -> Tuple[GroupMember, ...]:
    expected = ("group_id", "member_id", "display_name")
    _require_logical_columns(profile, expected)
    members = []
    for group_id, member_id, display_name in _rows(path, profile):
        if not _text(group_id).strip().endswith("@chatroom"):
            continue
        if not _text(member_id).strip():
            continue
        members.append(GroupMember(group_id, member_id, display_name))
    return tuple(members)


def load_contact_directory(
    databases: Mapping[DatabaseRole, Path],
    adapter: Wechat411363Adapter,
) -> ContactDirectory:
    """Load available contact roles; absent roles yield a stable empty portion."""

    contacts: Tuple[Contact, ...] = ()
    members: Tuple[GroupMember, ...] = ()
    contact_path = databases.get(DatabaseRole.CONTACTS)
    if contact_path is not None:
        contacts = _load_contacts(contact_path, adapter.table(DatabaseRole.CONTACTS))
    member_path = databases.get(DatabaseRole.GROUP_MEMBERS)
    if member_path is not None:
        members = _load_group_members(
            member_path, adapter.table(DatabaseRole.GROUP_MEMBERS)
        )
    return ContactDirectory.build(contacts, members)
