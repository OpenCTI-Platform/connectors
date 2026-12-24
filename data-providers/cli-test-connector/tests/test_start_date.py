from datetime import UTC, datetime, timedelta, timezone

import pytest

from cli_test_connector.start_date import InvalidStartDateError, parse_start_date


def test_date_and_time_with_z_suffix() -> None:
    assert parse_start_date("2026-12-01T00:00:00Z") == datetime(2026, 12, 1, tzinfo=UTC)


def test_date_only_is_midnight_utc() -> None:
    parsed = parse_start_date("2026-12-01")

    assert parsed == datetime(2026, 12, 1, tzinfo=UTC)
    assert parsed.utcoffset() == timedelta(0)


def test_time_without_time_zone_is_utc() -> None:
    assert parse_start_date("2026-12-01T08:30:00") == datetime(
        2026, 12, 1, 8, 30, tzinfo=UTC
    )


def test_offset_is_kept_as_given() -> None:
    parsed = parse_start_date("2026-12-01T10:00:00+02:00")

    assert parsed == datetime(2026, 12, 1, 10, tzinfo=timezone(timedelta(hours=2)))


@pytest.mark.parametrize("value", ["yesterday", "", "2026-13-01", "01/12/2026"])
def test_invalid_value_names_it(value: str) -> None:
    with pytest.raises(InvalidStartDateError, match="Invalid start date"):
        parse_start_date(value)
