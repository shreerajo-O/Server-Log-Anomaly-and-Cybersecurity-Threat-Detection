"""Custom exception hierarchy for SentinelLog CLI (Lab 2)."""


class SentinelLogError(Exception):
    """Base exception for all SentinelLog application errors."""


class MalformedLogLineError(SentinelLogError):
    """Raised when a server log line does not match the expected format."""

    def __init__(self, line_no: int, raw_line: str, reason: str) -> None:
        self.line_no = line_no
        self.raw_line = raw_line
        self.reason = reason
        preview = raw_line.strip()[:60]
        super().__init__(f"Line {line_no} malformed ({reason}): '{preview}'")


class InvalidThresholdError(SentinelLogError):
    """Raised when a negative or out-of-range detection threshold is supplied."""


class MissingColumnError(SentinelLogError):
    """Raised by analytics when required CSV columns are missing."""


class InvalidCSVMatrixError(SentinelLogError):
    """Raised when CSV metric data cannot be parsed into a numeric 2D array."""


class DatabaseConnectionError(SentinelLogError):
    """Raised when SQL or NoSQL storage is unreachable."""