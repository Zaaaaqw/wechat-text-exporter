"""Stable classification for non-sensitive Win32 process failures."""

from typing import Tuple

from .access_model import AccessOutcome


ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_INVALID_PARAMETER = 87
ERROR_NOT_FOUND = 1168


class Win32ProcessError(OSError):
    """Carry only an operation label and numeric Win32 error code."""

    def __init__(self, operation: str, error_code: int) -> None:
        self.operation = operation
        self.error_code = int(error_code)
        super().__init__(self.error_code, operation)


def classify_win32_error(error: Win32ProcessError) -> Tuple[AccessOutcome, str]:
    if error.error_code == ERROR_ACCESS_DENIED:
        return AccessOutcome.PROCESS_ACCESS_DENIED, "PROCESS_ACCESS_DENIED"
    if error.error_code == ERROR_INVALID_PARAMETER:
        return AccessOutcome.PROCESS_INVALID, "PROCESS_INVALID"
    if error.error_code in (ERROR_INVALID_HANDLE, ERROR_NOT_FOUND):
        return AccessOutcome.PROCESS_DISAPPEARED, "PROCESS_DISAPPEARED"
    return AccessOutcome.PROCESS_QUERY_FAILED, "PROCESS_QUERY_FAILED"
