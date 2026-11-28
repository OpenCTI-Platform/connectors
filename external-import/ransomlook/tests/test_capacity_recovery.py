"""Capacity failures must not let the initial history window slide forward."""

from datetime import timedelta

import pytest
from connector.recovery import RecoveryCapacityError

# pylint: disable=unused-import
from .test_overflow_progress import overflow_source  # noqa: F401
from .test_overflow_progress import Clock

# pylint: enable=unused-import


def test_initial_capacity_failure_pins_window_until_limits_are_raised(
    overflow_source, monkeypatch  # noqa: F811
):
    connector, rows, _, deliveries, state, _, _ = overflow_source
    connector.client.max_pages = 1
    connector.client.max_records = 1
    connector.config = connector.config.model_copy(
        update={
            "ransomlook": connector.config.ransomlook.model_copy(
                update={"max_pages_per_endpoint": 1, "max_records_per_endpoint": 1}
            )
        }
    )
    rows[:] = [
        {
            "group_name": "group",
            "post_title": title,
            "discovered": f"2026-11-{day}T00:00:00Z",
            "revision": "original",
        }
        for title, day in (("Old", "15"), ("New", "20"))
    ]
    with pytest.raises(RecoveryCapacityError, match=r"pending=3, limit=1"):
        connector.process_message()

    connector.helper.connector_logger.warning.assert_any_call(
        "RansomLook deferred window capacity exhausted",
        {"limit": 1, "pending_windows": 3},
    )
    recovery = state["value"]["claims"]["recovery"]
    assert recovery["start"] == "2026-11-14T12:00:00+00:00"
    assert recovery["end"] == "2026-11-21T12:00:00+00:00"
    monkeypatch.setattr(Clock, "current", Clock.current + timedelta(days=2))
    connector.client.max_pages = 10
    connector.client.max_records = 2
    connector.config = connector.config.model_copy(
        update={
            "ransomlook": connector.config.ransomlook.model_copy(
                update={
                    "max_pages_per_endpoint": 10,
                    "max_records_per_endpoint": 2,
                    "max_pending_claims": 2,
                }
            )
        }
    )
    for _ in range(20):
        connector.process_message()
        if any(report.name.endswith("Old") for report in deliveries):
            break
    else:
        pytest.fail("The old claim was lost after the capacity failure")


def test_initial_receipt_overflow_pins_window_without_advancing_cursor(
    overflow_source,  # noqa: F811
):
    connector, _, _, deliveries, state, _, _ = overflow_source
    connector.FETCH_CACHE_MAX_ENTRIES = 1

    with pytest.raises(RecoveryCapacityError):
        connector.process_message()

    connector.helper.connector_logger.warning.assert_any_call(
        "RansomLook recovery receipt capacity exhausted", {"limit": 1}
    )
    assert not deliveries
    claims = state["value"]["claims"]
    assert claims.get("last_successful_run") is None
    assert claims["recovery"]["start"] == "2026-11-14T12:00:00+00:00"
    assert claims["recovery"]["end"] == "2026-11-21T12:00:00+00:00"
    assert claims["recovery"]["receipts"] == {}
