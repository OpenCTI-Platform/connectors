"""Controls for bounded post-index progress and capacity deferral."""

from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock

import connector.api_client as module
import pytest

from .test_api_client import streaming_response


def instant(day):
    return datetime(2026, 1, day, tzinfo=timezone.utc)


def post(day):
    return {
        "group_name": "example",
        "post_title": f"victim-{day}",
        "discovered": f"2026-01-{day:02d}T00:00:00Z",
    }


def test_full_record_budget_defers_remaining_ranges_without_requests():
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_records=1, max_pages=10
    )
    ranges = []

    def fetch(_url, *, params, **_kwargs):
        start = date.fromisoformat(params["from"])
        end = date.fromisoformat(params["to"])
        ranges.append((start.isoformat(), end.isoformat()))
        return streaming_response(
            [
                post((start + timedelta(days=i)).day)
                for i in range((end - start).days + 1)
            ]
        )

    client.session.get = MagicMock(side_effect=fetch)
    batch = client.get_posts(instant(1), instant(7), record_budget=1)

    assert batch.posts == [post(1)]
    assert ranges == [
        ("2026-01-01", "2026-01-07"),
        ("2026-01-01", "2026-01-04"),
        ("2026-01-01", "2026-01-02"),
        ("2026-01-01", "2026-01-01"),
    ]
    assert [(item.start, item.end, item.reason) for item in batch.deferred_windows] == [
        ("2026-01-02", "2026-01-02", "post collection record budget exhausted"),
        ("2026-01-03", "2026-01-04", "post collection record budget exhausted"),
        ("2026-01-05", "2026-01-07", "post collection record budget exhausted"),
    ]
    assert client.request_attempts == 4


def test_single_day_fitting_response_limit_defers_when_collection_budget_is_short():
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_records=2
    )
    client._POST_WINDOW_DAYS = 1
    later = [post(2), {**post(2), "post_title": "another victim"}]
    client._get = MagicMock(side_effect=[[post(1)], later])

    batch = client.get_posts(instant(1), instant(2))

    assert batch.posts == [post(1)]
    assert batch.deferred_windows == [
        module.DeferredPostWindow(
            "2026-01-02", "2026-01-02", "post collection record budget exhausted"
        )
    ]
    client._get = MagicMock(return_value=later)
    retry = client.get_posts(instant(2), instant(2))
    assert retry.posts == later
    assert not retry.deferred_windows


def test_single_day_exceeding_response_limit_is_source_oversize():
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_records=2
    )
    client._get = MagicMock(return_value=[post(1), post(2), post(3)])
    batch = client.get_posts(instant(1), instant(1))
    assert batch.posts == []
    assert len(batch.deferred_windows) == 1
    assert batch.deferred_windows[0].reason == "RansomLookPostWindowTooLarge"


@pytest.mark.parametrize("records", [[], [post(1)]])
def test_request_budget_retains_completed_range_and_defers_unvisited(records):
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_requests_per_run=1
    )
    client._POST_WINDOW_DAYS = 1
    client.session.get = MagicMock(return_value=streaming_response(records))

    batch = client.get_posts(instant(1), instant(4))

    assert batch.posts == records
    assert [(item.start, item.end, item.reason) for item in batch.deferred_windows] == [
        (
            f"2026-01-0{day}",
            f"2026-01-0{day}",
            "post collection request budget exhausted",
        )
        for day in (2, 3, 4)
    ]
    assert client.session.get.call_count == 1


def test_budget_exhaustion_before_any_success_propagates():
    client = module.RansomLookAPIClient(MagicMock(), "https://example.test/api")
    client._get = MagicMock(side_effect=module.RansomLookCycleBudgetExhausted("budget"))
    with pytest.raises(module.RansomLookCycleBudgetExhausted, match="budget"):
        client.get_posts(instant(1), instant(2))


def test_oversized_parent_is_not_completed_progress():
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_records=1
    )
    client._get = MagicMock(
        side_effect=[
            [post(1), post(2)],
            module.RansomLookCycleBudgetExhausted("budget"),
        ]
    )
    with pytest.raises(module.RansomLookCycleBudgetExhausted, match="budget"):
        client.get_posts(instant(1), instant(2))


def test_budget_exhaustion_preserves_previously_deferred_days():
    client = module.RansomLookAPIClient(MagicMock(), "https://example.test/api")
    client._POST_WINDOW_DAYS = 1
    client._get = MagicMock(
        side_effect=[
            module.RansomLookPostWindowTooLarge("oversized"),
            module.RansomLookCycleBudgetExhausted("budget"),
        ]
    )

    batch = client.get_posts(instant(1), instant(3))

    assert [(w.start, w.end, w.reason) for w in batch.deferred_windows] == [
        ("2026-01-01", "2026-01-01", "RansomLookPostWindowTooLarge"),
        ("2026-01-02", "2026-01-02", module.POST_REQUEST_BUDGET_EXHAUSTED),
        ("2026-01-03", "2026-01-03", module.POST_REQUEST_BUDGET_EXHAUSTED),
    ]


def test_duration_budget_defers_exact_unvisited_subranges():
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_records=2
    )
    oversized = [post(1), post(2), post(3)]
    client._get = MagicMock(
        side_effect=[
            oversized,
            oversized,
            [post(1)],
            module.RansomLookCycleBudgetExhausted("run duration budget exhausted"),
        ]
    )

    batch = client.get_posts(instant(1), instant(7))

    assert batch.posts == [post(1)]
    assert [(item.start, item.end, item.reason) for item in batch.deferred_windows] == [
        ("2026-01-03", "2026-01-04", "post collection request budget exhausted"),
        ("2026-01-05", "2026-01-07", "post collection request budget exhausted"),
    ]
    assert client._get.call_count == 4


@pytest.mark.parametrize("kind", ["source_deferred", "transport"])
def test_non_capacity_stop_propagates_after_completed_range(kind):
    client = module.RansomLookAPIClient(MagicMock(), "https://example.test/api")
    client._POST_WINDOW_DAYS = 1
    if kind == "transport":
        failure = module.RansomLookCycleBudgetExhausted("timeout")
        failure.transport_reason = "timeout"
    else:
        failure = module.RansomLookSourceDeferred("cooldown")
    client._get = MagicMock(side_effect=[[], failure])
    with pytest.raises(type(failure)):
        client.get_posts(instant(1), instant(3))
    assert client._get.call_count == 2


def test_http_failure_consuming_budget_propagates_after_completed_range(monkeypatch):
    client = module.RansomLookAPIClient(
        MagicMock(), "https://example.test/api", max_requests_per_run=2
    )
    client._POST_WINDOW_DAYS = 1
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    failed = streaming_response({}, status=503)
    failed.raise_for_status.side_effect = module.requests.HTTPError("unavailable")
    client.session.get = MagicMock(side_effect=[streaming_response([]), failed])
    with pytest.raises(module.RansomLookCycleBudgetExhausted) as exc:
        client.get_posts(instant(1), instant(3))
    assert exc.value.source_failure
    assert client.session.get.call_count == 2
