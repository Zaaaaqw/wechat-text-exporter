"""RFC 4180 CSV export with spreadsheet-formula neutralization."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Callable

from .export_common import EXPORT_FIELDS, publish_text_export, record_mapping
from .pipeline import NormalizedIndex, PipelineCancelled


CSV_FIELDS = EXPORT_FIELDS
_FORMULA_TRIGGERS = frozenset("=+-@")


def _looks_like_formula(value: str) -> bool:
    if value.startswith(("\t", "\r", "\n")):
        return True
    candidate = value.lstrip(" \t\r\n")
    return bool(candidate) and candidate[0] in _FORMULA_TRIGGERS


def neutralize_csv_value(value: str) -> str:
    """Encode formula-looking cells, escaping real leading apostrophes too."""

    if value.startswith("'") or _looks_like_formula(value):
        return "'" + value
    return value


def restore_csv_value(value: str) -> str:
    """Reverse :func:`neutralize_csv_value` after parsing the CSV file."""

    if value.startswith("''"):
        return value[1:]
    if value.startswith("'") and _looks_like_formula(value[1:]):
        return value[1:]
    return value


def export_csv(
    index: NormalizedIndex,
    output_root: Path | str,
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> Path:
    """Stream the normalized index into ``messages.csv``."""

    def write(target, records, cancelled) -> None:
        writer = csv.DictWriter(
            target,
            fieldnames=CSV_FIELDS,
            extrasaction="raise",
            lineterminator="\r\n",
            quoting=csv.QUOTE_MINIMAL,
        )
        writer.writeheader()
        for record in records:
            if cancelled():
                raise PipelineCancelled("CSV export cancelled")
            writer.writerow(
                {
                    field: neutralize_csv_value(value)
                    for field, value in record_mapping(record).items()
                }
            )

    return publish_text_export(
        index,
        output_root,
        "csv",
        "utf-8-sig",
        "",
        write,
        cancel_requested=cancel_requested,
    )
