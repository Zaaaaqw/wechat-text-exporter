"""Read-only SQLite schema probing driven by explicit adapter profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import sqlite3
from typing import Iterable, Mapping, Tuple


class SchemaError(RuntimeError):
    """Base error for a decoded database whose schema is unsupported."""


class MissingSchemaError(SchemaError):
    """No table has every column required by a role profile."""


class AmbiguousSchemaError(SchemaError):
    """More than one table satisfies the same role profile."""


class AdapterProfileError(ValueError):
    """An adapter contains invalid or incomplete identifier mappings."""


class DatabaseRole(str, Enum):
    CONTACTS = "contacts"
    GROUP_MEMBERS = "group_members"
    MESSAGES = "messages"


def _validate_identifier(value: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise AdapterProfileError("SQLite identifiers must be non-empty text without NUL")
    return value


def quote_identifier(identifier: str) -> str:
    """Quote one previously accepted SQLite identifier."""

    return '"' + _validate_identifier(identifier).replace('"', '""') + '"'


@dataclass(frozen=True)
class TableShape:
    table_name: str
    columns: Tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "columns", tuple(self.columns))
        _validate_identifier(self.table_name)
        if not self.columns:
            raise AdapterProfileError("a table shape must contain at least one column")
        folded = tuple(_validate_identifier(column).casefold() for column in self.columns)
        if len(set(folded)) != len(folded):
            raise AdapterProfileError("table columns must be unique")

    def accepted_column(self, requested: str) -> str | None:
        requested_folded = _validate_identifier(requested).casefold()
        return next(
            (column for column in self.columns if column.casefold() == requested_folded),
            None,
        )


@dataclass(frozen=True)
class TableAdapter:
    """Logical-to-physical columns required for one database role."""

    role: DatabaseRole
    columns: Tuple[Tuple[str, str], ...]
    table_name: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "columns", tuple(tuple(item) for item in self.columns)
        )
        if not self.columns:
            raise AdapterProfileError("a table adapter must define required columns")
        logical = tuple(_validate_identifier(item[0]) for item in self.columns)
        physical = tuple(_validate_identifier(item[1]) for item in self.columns)
        if len(set(logical)) != len(logical):
            raise AdapterProfileError("logical column names must be unique")
        if len({item.casefold() for item in physical}) != len(physical):
            raise AdapterProfileError("physical column names must be unique")
        if self.table_name is not None:
            _validate_identifier(self.table_name)

    @property
    def required_columns(self) -> frozenset[str]:
        return frozenset(physical.casefold() for _, physical in self.columns)

    @property
    def logical_columns(self) -> Tuple[str, ...]:
        return tuple(logical for logical, _ in self.columns)

    def resolved_columns(self, shape: TableShape) -> Mapping[str, str]:
        resolved = {
            logical: shape.accepted_column(physical)
            for logical, physical in self.columns
        }
        if any(column is None for column in resolved.values()):
            raise MissingSchemaError(f"table {shape.table_name!r} lacks required columns")
        return {logical: column for logical, column in resolved.items() if column is not None}


@dataclass(frozen=True)
class Wechat411363MessageAdapter:
    """Explicit message semantics; real 4.1.13.63 codes await Task 16."""

    content_rules: Tuple[Tuple[str, str, str], ...]
    direction_rules: Tuple[Tuple[str, str], ...]
    local_account_id: str
    real_database_verified: bool = False
    version: str = field(default="4.1.13.63", init=False)

    def __post_init__(self) -> None:
        content_rules = tuple(tuple(item) for item in self.content_rules)
        direction_rules = tuple(tuple(item) for item in self.direction_rules)
        object.__setattr__(self, "content_rules", content_rules)
        object.__setattr__(self, "direction_rules", direction_rules)
        if (
            not isinstance(self.local_account_id, str)
            or not self.local_account_id.strip()
        ):
            raise AdapterProfileError("local account id must be non-empty text")
        object.__setattr__(self, "local_account_id", self.local_account_id.strip())

        content_pairs: set[tuple[str, str]] = set()
        for rule in content_rules:
            if len(rule) != 3:
                raise AdapterProfileError("content rules require type, subtype, and mode")
            message_type, subtype, mode = rule
            pair = (str(message_type), str(subtype))
            if pair in content_pairs:
                raise AdapterProfileError("message type/subtype rules must be unique")
            if mode not in {"plain", "xml", "zstd"}:
                raise AdapterProfileError(f"unsupported message content mode: {mode!r}")
            content_pairs.add(pair)

        direction_codes: set[str] = set()
        roles: set[str] = set()
        for rule in direction_rules:
            if len(rule) != 2:
                raise AdapterProfileError("direction rules require code and role")
            code, role = rule
            normalized_code = str(code)
            if normalized_code in direction_codes or role in roles:
                raise AdapterProfileError("message direction rules must be unique")
            if role not in {"incoming", "outgoing"}:
                raise AdapterProfileError(f"unsupported message direction: {role!r}")
            direction_codes.add(normalized_code)
            roles.add(role)
        if roles != {"incoming", "outgoing"}:
            raise AdapterProfileError("incoming and outgoing direction rules are required")

    def content_mode(self, message_type: object, subtype: object) -> str | None:
        pair = (str(message_type), str(subtype))
        for rule_type, rule_subtype, mode in self.content_rules:
            if pair == (str(rule_type), str(rule_subtype)):
                return mode
        return None

    def direction_role(self, direction: object) -> str | None:
        return next(
            (
                role
                for code, role in self.direction_rules
                if str(code) == str(direction)
            ),
            None,
        )

    def sender_id(
        self,
        stored_sender_id: str,
        prefixed_sender_id: str | None,
        direction_role: str,
    ) -> str | None:
        if direction_role == "outgoing":
            return self.local_account_id
        if direction_role != "incoming":
            return None
        if prefixed_sender_id and stored_sender_id:
            return (
                prefixed_sender_id
                if prefixed_sender_id == stored_sender_id
                else None
            )
        return prefixed_sender_id or stored_sender_id or None


@dataclass(frozen=True)
class Wechat411363Adapter:
    """Explicit 4.1.13.63 profile; real mappings are verified in Task 16."""

    tables: Tuple[TableAdapter, ...]
    real_database_verified: bool = False
    message: Wechat411363MessageAdapter | None = None
    version: str = field(default="4.1.13.63", init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "tables", tuple(self.tables))
        roles = tuple(table.role for table in self.tables)
        if len(set(roles)) != len(roles):
            raise AdapterProfileError("each database role may have only one table adapter")

    def table(self, role: DatabaseRole) -> TableAdapter:
        for table in self.tables:
            if table.role is role:
                return table
        raise AdapterProfileError(f"adapter has no profile for role {role.value}")

    def message_content_mode(self, message_type: object, subtype: object) -> str | None:
        """Classify a row using only explicit, version-scoped adapter rules."""

        return (
            None
            if self.message is None
            else self.message.content_mode(message_type, subtype)
        )

    def message_sender_id(
        self,
        stored_sender_id: str,
        prefixed_sender_id: str | None,
        direction_role: str,
    ) -> str | None:
        return (
            None
            if self.message is None
            else self.message.sender_id(
                stored_sender_id, prefixed_sender_id, direction_role
            )
        )

    def message_direction(self, direction: object) -> str | None:
        return (
            None
            if self.message is None
            else self.message.direction_role(direction)
        )


@dataclass(frozen=True)
class Wechat411365MessageAdapter(Wechat411363MessageAdapter):
    """Separate 4.1.13.65 message profile, unverified until live row checks."""

    version: str = field(default="4.1.13.65", init=False)


@dataclass(frozen=True)
class Wechat411365Adapter(Wechat411363Adapter):
    """Separate 4.1.13.65 schema profile, initially fail-closed."""

    version: str = field(default="4.1.13.65", init=False)
    message_semantics_verified: bool = False

    @classmethod
    def observed_metadata_profile(cls) -> "Wechat411365Adapter":
        """Map only columns confirmed by 4.1.13.65 schema metadata.

        This intentionally has no message semantics. In particular, Msg_<hash>
        does not expose a conversation identifier or a content subtype, and
        Name2Id's relationship to those tables needs separate validation.
        """

        return cls(
            tables=(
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
                ),
                TableAdapter(
                    DatabaseRole.MESSAGES,
                    (
                        ("message_id", "local_id"),
                        ("stored_sender_id", "real_sender_id"),
                        ("sent_at", "create_time"),
                        ("message_type", "local_type"),
                        ("message_content", "message_content"),
                        ("compress_content", "compress_content"),
                    ),
                ),
            ),
        )

    @classmethod
    def validated_profile(cls) -> "Wechat411365Adapter":
        """Return the profile backed by the recorded .65 machine evidence."""

        observed = cls.observed_metadata_profile()
        return cls(
            tables=observed.tables,
            real_database_verified=True,
            message_semantics_verified=True,
        )


@dataclass(frozen=True)
class Wechat411159Adapter(Wechat411363Adapter):
    """Independent .15.9 candidate; never inherits .65 acceptance flags."""

    version: str = field(default="4.1.15.9", init=False)
    message_semantics_verified: bool = False

    @classmethod
    def candidate_profile(cls) -> "Wechat411159Adapter":
        # Reuse column vocabulary as a hypothesis only. Live shape, sender,
        # timestamp and full-delivery checks must separately confirm it.
        tables = Wechat411365Adapter.observed_metadata_profile().tables
        return cls(tables=tables)


@dataclass(frozen=True)
class Wechat411156Adapter(Wechat411363Adapter):
    """Independent .15.6 candidate; verification flags begin false."""

    version: str = field(default="4.1.15.6", init=False)
    message_semantics_verified: bool = False

    @classmethod
    def candidate_profile(cls) -> "Wechat411156Adapter":
        tables = Wechat411365Adapter.observed_metadata_profile().tables
        return cls(tables=tables)


def _database_uri(path: Path) -> str:
    # pathlib performs the required URI escaping without a network namespace.
    return f"{path.expanduser().resolve(strict=True).as_uri()}?mode=ro&immutable=1"


def open_readonly_database(path: Path) -> sqlite3.Connection:
    """Open an existing decoded snapshot without WAL processing or write access."""

    connection = sqlite3.connect(_database_uri(Path(path)), uri=True)
    connection.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
    return connection


def probe_tables(connection: sqlite3.Connection) -> Tuple[TableShape, ...]:
    """Inspect table and column metadata without reading application rows."""

    table_rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    shapes = []
    for row in table_rows:
        table_name = _validate_identifier(row[0])
        pragma = f"PRAGMA table_info({quote_identifier(table_name)})"
        column_rows = connection.execute(pragma).fetchall()
        columns = tuple(_validate_identifier(row[1]) for row in column_rows)
        if columns:
            shapes.append(TableShape(table_name, columns))
    return tuple(shapes)


def select_table(
    shapes: Iterable[TableShape], profile: TableAdapter
) -> TableShape:
    required = profile.required_columns
    matches = tuple(
        shape
        for shape in shapes
        if (
            (profile.table_name is None or
             shape.table_name.casefold() == profile.table_name.casefold())
            and required.issubset({column.casefold() for column in shape.columns})
        )
    )
    if not matches:
        raise MissingSchemaError(
            f"no table satisfies required columns for {profile.role.value}"
        )
    if len(matches) != 1:
        names = ", ".join(sorted(shape.table_name for shape in matches))
        raise AmbiguousSchemaError(
            f"multiple tables satisfy required columns for {profile.role.value}: {names}"
        )
    return matches[0]
