"""Parse the start date given on the command line."""

from datetime import UTC, datetime


class InvalidStartDateError(ValueError):
    """The start date is not an ISO 8601 date or date and time."""


def parse_start_date(value: str) -> datetime:
    """Parse an ISO 8601 date or date and time. A value without time zone is UTC."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise InvalidStartDateError(
            f"Invalid start date {value!r}: expected ISO 8601, for example 2026-12-01 or "
            "2026-12-01T00:00:00Z"
        ) from None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed
