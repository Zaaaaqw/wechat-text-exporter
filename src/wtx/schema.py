"""Read-only SQLite schema probing driven by explicit adapter profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import sqlite3
from typing import Iterable, Mapping, Tuple
from urllib.parse import quote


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
class Wechat411363Adapter:
    """Explicit 4.1.13.63 profile; real mappings are verified in Task 16."""

    tables: Tuple[TableAdapter, ...]
    real_database_verified: bool = False
    # Synthetic rules are injected by parser tests.  The real 4.1.13.63
    # type/subtype mapping intentionally remains empty until Task 16 verifies it.
    message_rules: Tuple[Tuple[str, str, str], ...] = ()
    version: str = field(default="4.1.13.63", init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "tables", tuple(self.tables))
        object.__setattr__(
            self,
            "message_rules",
            tuple(tuple(item) for item in self.message_rules),
        )
        roles = tuple(table.role for table in self.tables)
        if len(set(roles)) != len(roles):
            raise AdapterProfileError("each database role may have only one table adapter")
        pairs: set[tuple[str, str]] = set()
        for rule in self.message_rules:
            if len(rule) != 3:
                raise AdapterProfileError("message rules must contain type, subtype, and mode")
            message_type, subtype, mode = rule
            pair = (str(message_type), str(subtype))
            if pair in pairs:
                raise AdapterProfileError("message type/subtype rules must be unique")
            if mode not in {"plain", "xml", "zstd"}:
                raise AdapterProfileError(f"unsupported message content mode: {mode!r}")
            pairs.add(pair)

    def table(self, role: DatabaseRole) -> TableAdapter:
        for table in self.tables:
            if table.role is role:
                return table
        raise AdapterProfileError(f"adapter has no profile for role {role.value}")

    def message_content_mode(self, message_type: object, subtype: object) -> str | None:
        """Classify a row using only explicit, version-scoped adapter rules."""

        pair = (str(message_type), str(subtype))
        for rule_type, rule_subtype, mode in self.message_rules:
            if pair == (str(rule_type), str(rule_subtype)):
                return mode
        return None


def _database_uri(path: Path) -> str:
    resolved = path.expanduser().resolve(strict=True).as_posix()
    return f"file:{quote(resolved, safe='/:')}?mode=ro&immutable=1"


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
        if required.issubset({column.casefold() for column in shape.columns})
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
