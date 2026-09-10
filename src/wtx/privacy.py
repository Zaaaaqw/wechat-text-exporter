"""Privacy primitives for short-lived secrets and redacted diagnostics."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Union


class SecretBytes:
    """Keep a mutable secret alive only for the duration of a context."""

    def __init__(self, value: Union[bytes, bytearray, memoryview]):
        """Copy into exclusively owned storage so the source can be zeroized."""

        # This internal copy is required to separate AccessMaterial ownership from
        # the scanner buffer, which is cleared immediately after classification.
        self._value = bytearray(value)
        self._active = False
        self._cleared = False

    def reveal(self) -> bytes:
        """Return an immutable copy whose remaining lifetime is caller-controlled."""

        if self._cleared:
            raise RuntimeError("secret has been cleared")
        if not self._active:
            raise RuntimeError("secret is available only inside an active context")
        return bytes(self._value)

    def clear(self) -> None:
        for index in range(len(self._value)):
            self._value[index] = 0
        self._active = False
        self._cleared = True

    def __enter__(self) -> "SecretBytes":
        if self._cleared:
            raise RuntimeError("secret has been cleared")
        if self._active:
            raise RuntimeError("secret context is already active")
        self._active = True
        return self

    def __exit__(self, *_exc: object) -> None:
        self.clear()

    def __repr__(self) -> str:
        return "SecretBytes(<redacted>)"


class PrivacyFilter(logging.Filter):
    """Remove key material and untrusted formatting arguments from log records."""

    KEY_PATTERN = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.KEY_PATTERN.sub("<redacted-key>", str(record.msg))
        record.args = ()
        if record.exc_info:
            exc_type = record.exc_info[0]
            exception_type = exc_type.__name__ if exc_type is not None else "unknown"
            record.msg = (
                f"{record.msg} [exception={exception_type} <redacted-exception>]"
            )
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


def configure_logging(log_dir: Path) -> logging.Logger:
    """Create the application logger with privacy filtering at its handler."""

    log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_dir / "application.log", encoding="utf-8")
    handler.addFilter(PrivacyFilter())

    logger = logging.getLogger("wtx")
    for old_handler in logger.handlers:
        old_handler.close()
    logger.handlers[:] = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger
