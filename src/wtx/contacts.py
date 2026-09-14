"""Contact and group-member parsing from decoded immutable snapshots."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Iterable, Iterator, Mapping, Tuple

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


MAX_TEXT_BYTES = 16 * 1024 * 1024
FETCH_BATCH_SIZE = 1000


class OversizedFieldError(ValueError):
    """A contact field exceeded the parser's fixed memory bound."""


def _required_text(value: object, field: str) -> str:
    text = _text(value, field).strip()
    if not text:
        raise ValueError(f"{field} must be non-empty")
    return text


def _text(value: object, field: str = "text") -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        if len(value) > MAX_TEXT_BYTES:
            raise OversizedFieldError(f"{field} exceeds 16 MiB")
        encoded_size = 0
        for offset in range(0, len(value), 64 * 1024):
            encoded_size += len(
                value[offset : offset + 64 * 1024].encode(
                    "utf-8", errors="replace"
                )
            )
            if encoded_size > MAX_TEXT_BYTES:
                raise OversizedFieldError(f"{field} exceeds 16 MiB")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        byte_count = value.nbytes if isinstance(value, memoryview) else len(value)
        if byte_count > MAX_TEXT_BYTES:
            raise OversizedFieldError(f"{field} exceeds 16 MiB")
        raw = bytes(value)
        return raw.decode("utf-8", errors="replace")
    return _text(str(value), field)


def _flag(value: object) -> bool:
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        normalized = _text(value, "deleted").strip().casefold()
        if normalized in {"", "false", "no", "off"}:
            return False
        if normalized in {"true", "yes", "on"}:
            return True
        try:
            return int(normalized, 10) != 0
        except ValueError:
            # Unknown non-empty deletion markers are conservatively treated as set.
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
        object.__setattr__(self, "nickname", _text(self.nickname, "nickname").strip())
        object.__setattr__(self, "remark", _text(self.remark, "remark").strip())
        object.__setattr__(self, "alias", _text(self.alias, "alias").strip())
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
        object.__setattr__(
            self, "display_name", _text(self.display_name, "display_name").strip()
        )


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
    _contact_index: Mapping[str, Contact] = field(init=False, repr=False, compare=False)
    _group_member_index: Mapping[tuple[str, str], GroupMember] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        contact_by_id: dict[str, Contact] = {}
        for contact in self.contacts:
            current = contact_by_id.get(contact.stable_id)
            if current is None or _contact_choice(contact) < _contact_choice(current):
                contact_by_id[contact.stable_id] = contact

        member_by_key: dict[tuple[str, str], GroupMember] = {}
        for member in self.group_members:
            key = (member.group_id, member.member_id)
            current = member_by_key.get(key)
            if current is None or _member_choice(member) < _member_choice(current):
                member_by_key[key] = member

        object.__setattr__(
            self,
            "contacts",
            tuple(contact_by_id[key] for key in sorted(contact_by_id)),
        )
        object.__setattr__(
            self,
            "group_members",
            tuple(member_by_key[key] for key in sorted(member_by_key)),
        )
        object.__setattr__(
            self, "_contact_index", MappingProxyType(dict(contact_by_id))
        )
        object.__setattr__(
            self, "_group_member_index", MappingProxyType(dict(member_by_key))
        )

    @classmethod
    def build(
        cls,
        contacts: Iterable[Contact],
        group_members: Iterable[GroupMember],
    ) -> "ContactDirectory":
        return cls(tuple(contacts), tuple(group_members))

    def contact(self, stable_id: str) -> Contact | None:
        return self._contact_index.get(stable_id)

    def display_name(self, stable_id: str, group_id: str | None = None) -> str:
        if group_id is not None:
            member = self._group_member_index.get((group_id, stable_id))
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


def _rows(path: Path, profile: TableAdapter) -> Iterator[tuple[object, ...]]:
    with closing(open_readonly_database(path)) as connection:
        shape = select_table(probe_tables(connection), profile)
        resolved = profile.resolved_columns(shape)
        selected = tuple(resolved[logical] for logical in profile.logical_columns)
        select_list = ", ".join(quote_identifier(column) for column in selected)
        table = quote_identifier(shape.table_name)
        order = ", ".join(quote_identifier(column) for column in selected)
        # Identifiers come only from the accepted schema/profile intersection.
        query = f"SELECT {select_list} FROM {table} ORDER BY {order}"
        cursor = connection.execute(query)
        try:
            while True:
                batch = cursor.fetchmany(FETCH_BATCH_SIZE)
                if not batch:
                    break
                yield from batch
        finally:
            cursor.close()


def _load_contacts(path: Path, profile: TableAdapter) -> Iterator[Contact]:
    expected = ("stable_id", "nickname", "remark", "alias", "deleted")
    _require_logical_columns(profile, expected)
    for stable_id, nickname, remark, alias, deleted in _rows(path, profile):
        if not _text(stable_id, "stable_id").strip():
            continue
        yield Contact(stable_id, nickname, remark, alias, deleted)


def _load_group_members(path: Path, profile: TableAdapter) -> Iterator[GroupMember]:
    expected_without_display_name = ("group_id", "member_id")
    expected_with_display_name = (*expected_without_display_name, "display_name")
    if profile.logical_columns not in {
        expected_without_display_name,
        expected_with_display_name,
    }:
        raise AdapterProfileError(
            "group_members profile must map logical columns "
            "('group_id', 'member_id') with optional trailing 'display_name'"
        )
    for row in _rows(path, profile):
        group_id, member_id = row[:2]
        display_name = row[2] if len(row) == 3 else ""
        if not _text(group_id, "group_id").strip().endswith("@chatroom"):
            continue
        if not _text(member_id, "member_id").strip():
            continue
        yield GroupMember(group_id, member_id, display_name)


def load_contact_directory(
    databases: Mapping[DatabaseRole, Path],
    adapter: Wechat411363Adapter,
) -> ContactDirectory:
    """Load available contact roles; absent roles yield a stable empty portion."""

    contacts: Iterable[Contact] = ()
    members: Iterable[GroupMember] = ()
    contact_path = databases.get(DatabaseRole.CONTACTS)
    if contact_path is not None:
        contacts = _load_contacts(contact_path, adapter.table(DatabaseRole.CONTACTS))
    member_path = databases.get(DatabaseRole.GROUP_MEMBERS)
    if member_path is not None:
        members = _load_group_members(
            member_path, adapter.table(DatabaseRole.GROUP_MEMBERS)
        )
    return ContactDirectory.build(contacts, members)
