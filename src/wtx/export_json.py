"""Streaming non-ASCII JSON export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Mapping

from .export_common import EXPORT_FIELDS, publish_text_export, record_mapping
from .pipeline import NormalizedIndex, PipelineCancelled


JSON_FIELDS = EXPORT_FIELDS


def export_json(
    index: NormalizedIndex,
    output_root: Path | str,
    metadata: Mapping[str, object],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> Path:
    """Stream the normalized index into ``messages.json``."""

    def write(target, records, cancelled) -> None:
        target.write('{"metadata":')
        json.dump(
            metadata,
            target,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        target.write(',"messages":[')
        first = True
        for record in records:
            if cancelled():
                raise PipelineCancelled("JSON export cancelled")
            if not first:
                target.write(",")
            json.dump(
                record_mapping(record),
                target,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            first = False
        target.write("]}")
        target.write("\n")

    return publish_text_export(
        index,
        output_root,
        "json",
        "utf-8",
        "\n",
        write,
        cancel_requested=cancel_requested,
    )
