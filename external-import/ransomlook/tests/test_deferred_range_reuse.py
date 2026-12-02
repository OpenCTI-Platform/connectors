"""Tests for avoiding repeated source index requests during recovery."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from connector.api_client import (
    POST_RECORD_BUDGET_EXHAUSTED,
    DeferredPostWindow,
    PostBatch,
    RansomLookAPIError,
    RansomLookCycleBudgetExhausted,
)

from .test_connector import make_connector


def window_record(start="2026-01-01", end="2026-01-01"):
    return {"status": "pending", "start": start, "end": end}


@pytest.mark.parametrize(
    "window,batch,expected",
    [
        (None, PostBatch([], []), True),
        (window_record("2026-01-01", "2026-01-02"), PostBatch([], []), True),
        (window_record(), PostBatch([], []), False),
        (
            None,
            PostBatch(
                [],
                [DeferredPostWindow("2026-01-02", "2026-01-02", "budget")],
            ),
            False,
        ),
        (None, [], False),
    ],
)
def test_full_window_scanned_requires_complete_index_batch(window, batch, expected):
    connector = make_connector(enrich_actor_profiles=False)
    connector._recovery = object()
    connector.client.get_posts = MagicMock(return_value=batch)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = datetime(2026, 1, 2, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        start, end, {}, deferred_windows={"old": window} if window else {}
    )

    assert cycle.full_window_scanned is expected


@pytest.mark.parametrize("deferred", [False, True])
def test_first_range_budget_exhaustion_without_returned_progress_propagates(deferred):
    connector = make_connector(enrich_actor_profiles=False)
    connector.client.get_posts = MagicMock(
        side_effect=RansomLookCycleBudgetExhausted("budget exhausted")
    )
    day = datetime(2026, 1, 1, tzinfo=timezone.utc)
    windows = {"old": window_record()} if deferred else {}

    with pytest.raises(RansomLookCycleBudgetExhausted, match="budget exhausted"):
        connector._collect_cycle(day, day, {}, deferred_windows=windows)
    connector.client.get_posts.assert_called_once()


def test_zero_record_budget_defers_without_using_a_request():
    connector = make_connector(enrich_actor_profiles=False, max_records_per_endpoint=1)
    connector.client._get = MagicMock()
    day = datetime(2026, 1, 1, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        day, day, {}, pending_claims={"reserved": {"status": "pending"}}
    )

    assert [window.reason for window in cycle.deferred_windows] == [
        POST_RECORD_BUDGET_EXHAUSTED
    ]
    connector.client._get.assert_not_called()


def test_recovery_prioritizes_pending_claims_after_index_starvation():
    connector = make_connector(
        enrich_actor_profiles=False,
        import_torrents=False,
        import_leaks=False,
        import_analyses=False,
        max_records_per_endpoint=2,
        max_requests_per_run=10,
    )
    connector._recovery = SimpleNamespace(prioritize_pending=True)
    connector.client._POST_WINDOW_DAYS = 1
    post = {
        "group_name": "group",
        "post_title": "pending",
        "discovered": "2026-01-01T00:00:00Z",
    }
    pending = connector._claim_retry_record(post, ["budget"], None, attempted=False)
    key = connector._claim_state_key_from_post(post)

    def index(_path, **_kwargs):
        connector.client._consume_attempt()
        return [post, {**post, "post_title": "other"}]

    connector.client._get = index

    def group(_name):
        connector.client._consume_attempt()
        connector.client._consume_attempt()  # A transient failure consumed a retry.
        return {}, [], True

    def detail(_name, _title):
        connector.client._consume_attempt()
        return {}, True

    connector._try_get_group_data = MagicMock(side_effect=group)
    connector._get_post_data = MagicMock(side_effect=detail)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = datetime(2026, 1, 7, tzinfo=timezone.utc)
    cycle = connector._collect_cycle(
        start,
        end,
        {},
        pending_claims={key: pending},
        deferred_windows={"old": window_record("2026-01-01", "2026-01-07")},
    )

    connector._try_get_group_data.assert_called_once()
    connector._get_post_data.assert_called_once()
    assert connector.client.request_attempts == 3
    assert connector.client.max_requests_per_run == 10
    assert key in cycle.processed_claim_keys
    assert cycle.retry_without_full_index


def test_duration_exhaustion_is_not_misclassified_as_a_request_reservation():
    connector = make_connector(enrich_actor_profiles=False)
    connector._recovery = SimpleNamespace(prioritize_pending=True)
    connector.client.remaining_seconds = MagicMock(
        side_effect=RansomLookCycleBudgetExhausted("duration exhausted")
    )
    pending = {"key": {"status": "pending"}}
    day = datetime(2026, 1, 1, tzinfo=timezone.utc)

    with pytest.raises(RansomLookCycleBudgetExhausted, match="duration exhausted"):
        connector._collect_cycle(day, day, {}, pending_claims=pending)


def test_duration_exhaustion_propagates_when_reserve_uses_entire_budget():
    connector = make_connector(
        enrich_actor_profiles=False,
        max_records_per_endpoint=50,
        max_requests_per_run=10,
    )
    connector._recovery = SimpleNamespace(prioritize_pending=True)
    connector.client.remaining_seconds = MagicMock(
        side_effect=RansomLookCycleBudgetExhausted("duration exhausted")
    )
    pending = {str(index): {"status": "pending"} for index in range(10)}
    day = datetime(2026, 1, 1, tzinfo=timezone.utc)

    with pytest.raises(RansomLookCycleBudgetExhausted, match="duration exhausted"):
        connector._collect_cycle(day, day, {}, pending_claims=pending)


@pytest.mark.parametrize("deferred", [False, True])
@pytest.mark.parametrize("failure_kind", ["budget", "transport", "source"])
def test_budget_exhaustion_after_returned_progress(deferred, failure_kind):
    connector = make_connector(enrich_actor_profiles=False)
    failure = RansomLookCycleBudgetExhausted("budget exhausted")
    if failure_kind == "transport":
        failure.transport_reason = "timeout"
    elif failure_kind == "source":
        failure.source_failure = True
    connector.client.get_posts = MagicMock(side_effect=[PostBatch([], []), failure])
    windows = {"first": window_record()}
    if deferred:
        windows["second"] = window_record("2026-01-02", "2026-01-02")
    day = datetime(2026, 1, 3, tzinfo=timezone.utc)

    if failure_kind != "budget":
        with pytest.raises(RansomLookCycleBudgetExhausted) as raised:
            connector._collect_cycle(day, day, {}, deferred_windows=windows)
        assert raised.value is failure
    else:
        cycle = connector._collect_cycle(day, day, {}, deferred_windows=windows)
        assert cycle.resolved_deferred_keys == {"first"}
        assert any(
            window.reason == connector.REQUEST_BUDGET_WINDOW_REASON
            for window in cycle.deferred_windows
        )
    assert connector.client.get_posts.call_count == 2


def test_successful_matching_deferred_window_fetches_index_once():
    connector = make_connector(enrich_actor_profiles=False)
    connector.client._get = MagicMock(return_value={"posts": []})
    start = datetime(2026, 1, 1, 6, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        start, end, {}, deferred_windows={"old": window_record()}
    )

    connector.client._get.assert_called_once_with(
        "posts", params={"from": "2026-01-01", "to": "2026-01-01"}
    )
    assert cycle.resolved_deferred_keys == {"old"}
    assert cycle.deferred_windows == []


def test_populated_matching_window_preserves_records_when_budget_is_full():
    connector = make_connector(
        enrich_actor_profiles=False,
        import_torrents=False,
        import_leaks=False,
        import_analyses=False,
        max_records_per_endpoint=1,
    )
    post = {
        "group_name": "group",
        "post_title": "victim",
        "discovered": "2026-01-01T10:00:00Z",
    }
    connector.client._get = MagicMock(return_value={"posts": [post]})
    connector.client.get_group = MagicMock(return_value=({}, []))
    connector.client.get_post = MagicMock(return_value={"description": "detail"})
    start = datetime(2026, 1, 1, 6, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        start, end, {}, deferred_windows={"old": window_record()}
    )

    assert connector.client._get.call_count == 1
    assert connector.metrics.fetched_posts == 1
    assert len([obj for obj in cycle.claims if obj.type == "report"]) == 1
    assert cycle.resolved_deferred_keys == {"old"}
    assert not cycle.deferred_windows


def test_matching_retry_preserves_identity_for_a_corrected_timestamp():
    connector = make_connector(
        enrich_actor_profiles=False,
        import_torrents=False,
        import_leaks=False,
        import_analyses=False,
    )
    post = {
        "group_name": "group",
        "post_title": "victim",
        "discovered": "2026-01-01T10:00:00Z",
    }
    old = "2026-01-01T09:00:00+00:00"
    route = connector._claim_state_key(connector.converter.claim_route_identity(post))
    occurrence = connector._claim_state_key(old)
    registry = {
        route: {
            "occurrences": {
                occurrence: {
                    "identity_discovered": old,
                    "last_seen": old,
                    "aliases": [old],
                    "source_ids": [],
                }
            }
        }
    }
    connector.client._get = MagicMock(return_value={"posts": [post]})
    connector.client.get_group = MagicMock(return_value=({}, []))
    connector.client.get_post = MagicMock(return_value={"description": "detail"})
    start = datetime(2026, 1, 1, 6, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        start,
        end,
        {},
        deferred_windows={"old": window_record()},
        route_registry=registry,
    )

    assert connector.client._get.call_count == 1
    assert list(cycle.route_registry_updates[route]["occurrences"]) == [occurrence]


def test_matching_window_still_processes_reserved_pending_claims():
    connector = make_connector(
        enrich_actor_profiles=False,
        import_torrents=False,
        import_leaks=False,
        import_analyses=False,
        max_records_per_endpoint=2,
    )
    post = {
        "group_name": "group",
        "post_title": "new victim",
        "discovered": "2026-01-01T10:00:00Z",
    }
    pending = {
        "status": "pending",
        "group_name": "group",
        "post_title": "pending victim",
        "discovered": "2025-12-20T10:00:00Z",
    }
    connector.client._get = MagicMock(return_value={"posts": [post]})
    connector.client.get_group = MagicMock(return_value=({}, []))
    connector.client.get_post = MagicMock(return_value={"description": "detail"})
    start = datetime(2026, 1, 1, 6, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        start,
        end,
        {},
        pending_claims={"pending": pending},
        deferred_windows={"old": window_record()},
    )

    assert connector.client._get.call_count == 1
    assert len([obj for obj in cycle.claims if obj.type == "report"]) == 2
    assert not cycle.incomplete_claims
    assert not cycle.deferred_windows


def test_partial_matching_window_still_fetches_normal_window():
    connector = make_connector(enrich_actor_profiles=False)
    child = DeferredPostWindow("2026-01-01", "2026-01-01", "limit")
    connector.client.get_posts = MagicMock(
        side_effect=[PostBatch([], [child]), PostBatch([], [])]
    )
    day = datetime(2026, 1, 1, tzinfo=timezone.utc)

    cycle = connector._collect_cycle(
        day, day, {}, deferred_windows={"old": window_record()}
    )

    assert connector.client.get_posts.call_count == 2
    assert cycle.resolved_deferred_keys == {"old"}
    assert len(cycle.deferred_windows) == 1


def test_different_deferred_window_does_not_skip_normal_window():
    connector = make_connector(enrich_actor_profiles=False)
    connector.client._get = MagicMock(return_value={"posts": []})
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = datetime(2026, 1, 2, tzinfo=timezone.utc)

    connector._collect_cycle(start, end, {}, deferred_windows={"old": window_record()})

    assert connector.client._get.call_count == 2
    assert connector.client._get.call_args_list[1].kwargs["params"] == {
        "from": "2026-01-01",
        "to": "2026-01-02",
    }


def test_deferred_request_failure_is_propagated():
    connector = make_connector(enrich_actor_profiles=False)
    connector.client._get = MagicMock(side_effect=RansomLookAPIError("failure"))
    day = datetime(2026, 1, 1, tzinfo=timezone.utc)

    with pytest.raises(RansomLookAPIError, match="failure"):
        connector._collect_cycle(
            day, day, {}, deferred_windows={"old": window_record()}
        )


def test_invalid_window_is_not_hidden_by_a_successful_retry():
    connector = make_connector(enrich_actor_profiles=False)
    connector.client._get = MagicMock(return_value={"posts": []})
    start = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, 6, tzinfo=timezone.utc)

    with pytest.raises(ValueError, match="start is after"):
        connector._collect_cycle(
            start, end, {}, deferred_windows={"old": window_record()}
        )
    connector.client._get.assert_not_called()
