from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from connector.api_client import DeferredPostWindow, PostBatch
from connector.connector import CollectionCycle, RansomLookConnector
from connector.recovery import RecoveryCapacityError

from .test_connector import make_connector


@pytest.mark.parametrize("reason", sorted(RansomLookConnector.CAPACITY_WINDOW_REASONS))
def test_capacity_deferred_window_does_not_consume_failure_budget(reason):
    connector = make_connector(max_claim_retries=2, retry_max_age_days=1)
    now = datetime.now(timezone.utc)
    window = DeferredPostWindow("2026-01-01", "2026-01-01", reason)
    key = connector._deferred_window_key(window.start, window.end)
    current = {
        key: {
            "start": window.start,
            "end": window.end,
            "reason": "earlier failure",
            "attempts": 1,
            "first_failed_at": (now - timedelta(days=2)).isoformat(),
            "status": "pending",
        }
    }
    cycle = CollectionCycle([], [], {}, deferred_windows=[window])
    for _ in range(3):
        current = connector._next_deferred_windows(current, cycle, now)
        assert current[key]["attempts"] == 1
        assert current[key]["status"] == "pending"
        assert current[key]["first_failed_at"] == (now - timedelta(days=2)).isoformat()


def test_unattempted_claim_does_not_consume_failure_budget():
    connector = make_connector(max_claim_retries=2, retry_max_age_days=1)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    key = connector._claim_state_key_from_post(post)
    previous = connector._claim_retry_record(post, ["detail"], None)
    previous["first_failed_at"] = (
        datetime.now(timezone.utc) - timedelta(hours=2)
    ).isoformat()
    pending = {key: previous}
    for _ in range(3):
        incomplete = {}
        connector._retain_request_budget_claims(
            [(post, "claim", datetime.now(timezone.utc))], incomplete, pending
        )
        pending = incomplete
        assert pending[key]["attempts"] == 1
        assert pending[key]["status"] == "pending"
    assert (
        connector._claim_retry_record(post, ["detail"], pending[key])["status"]
        == "blocked"
    )


def test_unattempted_claim_blocks_expired_prior_failure():
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    previous = connector._claim_retry_record(post, ["detail"], None)
    previous["first_failed_at"] = (
        datetime.now(timezone.utc) - timedelta(days=2)
    ).isoformat()
    record = connector._claim_retry_record(
        post, ["request-budget"], previous, attempted=False
    )
    assert record["status"] == "blocked"
    assert record["attempts"] == 1
    assert record["first_failed_at"] == previous["first_failed_at"]


@pytest.mark.parametrize("attempted", [False, True])
def test_string_zero_attempts_does_not_start_claim_age_early(attempted):
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    previous = {
        "attempts": "0",
        "first_failed_at": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(),
        "status": "pending",
    }
    record = connector._claim_retry_record(
        post, ["detail"], previous, attempted=attempted
    )
    assert record["status"] == "pending"
    assert record["attempts"] == int(attempted)
    if attempted:
        assert datetime.fromisoformat(record["first_failed_at"]) > datetime.now(
            timezone.utc
        ) - timedelta(minutes=1)
    else:
        assert record["first_failed_at"] is None


@pytest.mark.parametrize("capacity_only", [False, True])
def test_string_zero_attempts_does_not_start_window_age_early(capacity_only):
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    now = datetime.now(timezone.utc)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON if capacity_only else "failure"
    window = DeferredPostWindow("2026-01-01", "2026-01-01", reason)
    key = connector._deferred_window_key(window.start, window.end)
    previous = {
        "start": window.start,
        "end": window.end,
        "attempts": "0",
        "first_failed_at": (now - timedelta(days=2)).isoformat(),
        "status": "pending",
    }
    state = connector._next_deferred_windows(
        {key: previous}, CollectionCycle([], [], {}, deferred_windows=[window]), now
    )
    record = state[key]
    assert record["status"] == "pending"
    assert record["attempts"] == int(not capacity_only)
    assert record["first_failed_at"] == (None if capacity_only else now.isoformat())


@pytest.mark.parametrize("attempts", [1, "1"])
def test_nonzero_attempts_preserve_prior_failure_age(attempts):
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    now = datetime.now(timezone.utc)
    first_failed_at = (now - timedelta(days=2)).isoformat()
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    previous = {"attempts": attempts, "first_failed_at": first_failed_at}
    claim = connector._claim_retry_record(post, ["detail"], previous)
    assert claim["status"] == "blocked"
    assert claim["first_failed_at"] == first_failed_at

    window = DeferredPostWindow("2026-01-01", "2026-01-01", "failure")
    key = connector._deferred_window_key(window.start, window.end)
    prior_window = {**previous, "start": window.start, "end": window.end}
    state = connector._next_deferred_windows(
        {key: prior_window}, CollectionCycle([], [], {}, deferred_windows=[window]), now
    )
    assert state[key]["status"] == "blocked"
    assert state[key]["first_failed_at"] == first_failed_at


@pytest.mark.parametrize("invalid_attempts", [None, "", "invalid", -1, "-1", True, 1.5])
@pytest.mark.parametrize("attempted", [False, True])
def test_invalid_claim_attempt_count_blocks_without_resetting_history(
    invalid_attempts, attempted
):
    connector = make_connector(max_claim_retries=3)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    record = connector._claim_retry_record(
        post,
        ["detail"],
        {"attempts": invalid_attempts, "status": "pending"},
        attempted=attempted,
    )
    assert record["status"] == "blocked"
    assert record["attempts"] == 3
    key = connector._claim_state_key_from_post(post)
    connector.helper.get_state.return_value = {
        "claims": {"pending_claims": {key: record}}
    }
    assert (
        connector._load_state()["claims"]["pending_claims"][key]["status"] == "blocked"
    )
    connector.helper.connector_logger.warning.assert_any_call(
        "Invalid RansomLook retry count; blocking work", meta={"scope": "claim"}
    )


@pytest.mark.parametrize("invalid_attempts", [None, "", "invalid", -1, "-1", True, 1.5])
@pytest.mark.parametrize("capacity_only", [False, True])
@pytest.mark.parametrize("in_metadata", [False, True])
def test_invalid_window_attempt_count_blocks_without_resetting_history(
    invalid_attempts, capacity_only, in_metadata
):
    connector = make_connector(max_claim_retries=3)
    now = datetime.now(timezone.utc)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON if capacity_only else "failure"
    window = DeferredPostWindow("2026-01-01", "2026-01-01", reason)
    key = connector._deferred_window_key(window.start, window.end)
    previous = {
        "start": window.start,
        "end": window.end,
        "attempts": invalid_attempts,
        "status": "pending",
    }
    current = {} if in_metadata else {key: previous}
    metadata = {key: previous} if in_metadata else {}
    cycle = CollectionCycle(
        [], [], {}, deferred_windows=[window], deferred_window_metadata=metadata
    )
    record = connector._next_deferred_windows(current, cycle, now)[key]
    assert record["status"] == "blocked"
    assert record["attempts"] == 3
    connector.helper.get_state.return_value = {
        "claims": {"deferred_windows": {key: record}}
    }
    assert (
        connector._load_state()["claims"]["deferred_windows"][key]["status"]
        == "blocked"
    )
    connector.helper.connector_logger.warning.assert_any_call(
        "Invalid RansomLook retry count; blocking work",
        meta={"scope": "deferred-window"},
    )


@pytest.mark.parametrize(
    "invalid_timestamp", ["invalid", 123, "0001-01-01T00:00:00+14:00"]
)
def test_invalid_window_count_and_timestamp_keep_blocked_record(invalid_timestamp):
    connector = make_connector(max_claim_retries=3)
    window = DeferredPostWindow(
        "2026-01-01", "2026-01-01", connector.REQUEST_BUDGET_WINDOW_REASON
    )
    key = connector._deferred_window_key(window.start, window.end)
    previous = {
        "start": window.start,
        "end": window.end,
        "attempts": "invalid",
        "first_failed_at": invalid_timestamp,
        "status": "pending",
    }
    cycle = CollectionCycle([], [], {}, deferred_windows=[window])
    record = connector._next_deferred_windows(
        {key: previous}, cycle, datetime.now(timezone.utc)
    )[key]
    assert record["status"] == "blocked"
    assert record["attempts"] == 3
    assert record["first_failed_at"] is None
    connector.helper.get_state.return_value = {
        "claims": {"deferred_windows": {key: record}}
    }
    assert (
        connector._load_state()["claims"]["deferred_windows"][key]["status"]
        == "blocked"
    )


@pytest.mark.parametrize("attempts", [2, 3])
def test_unattempted_claim_does_not_reopen_exhausted_retry_count(attempts):
    connector = make_connector(max_claim_retries=2)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    previous = {
        "attempts": attempts,
        "first_failed_at": datetime.now(timezone.utc).isoformat(),
        "status": "pending",
    }
    record = connector._claim_retry_record(
        post, ["request-budget"], previous, attempted=False
    )
    assert record["status"] == "blocked"
    assert record["attempts"] == 2


def test_index_capacity_preserves_remaining_windows_without_more_requests():
    connector = make_connector()
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    first = {"start": "2026-01-01", "end": "2026-01-02", "status": "pending"}
    second = {
        "start": "2026-01-03",
        "end": "2026-01-03",
        "status": "pending",
        "attempts": 0,
        "first_failed_at": "2026-01-03T00:00:00+00:00",
    }
    first_key = connector._deferred_window_key(first["start"], first["end"])
    second_key = connector._deferred_window_key(second["start"], second["end"])
    deferred = DeferredPostWindow("2026-01-02", "2026-01-02", reason)
    connector.client.get_posts = MagicMock(return_value=PostBatch([], [deferred]))
    cycle = connector._collect_cycle(
        datetime(2026, 1, 4, tzinfo=timezone.utc),
        datetime(2026, 1, 5, tzinfo=timezone.utc),
        {},
        deferred_windows={first_key: first, second_key: second},
    )
    assert connector.client.get_posts.call_count == 1
    assert cycle.resolved_deferred_keys == {first_key}
    assert cycle.deferred_windows == [
        deferred,
        DeferredPostWindow("2026-01-04", "2026-01-05", reason),
    ]
    state = connector._next_deferred_windows(
        {first_key: first, second_key: second}, cycle, datetime.now(timezone.utc)
    )
    assert second_key in state
    assert all(
        record["status"] == "pending" and record["attempts"] == 0
        for record in state.values()
    )


def test_partial_retry_matching_normal_range_does_not_repeat_full_range():
    connector = make_connector()
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    record = {"start": "2026-01-01", "end": "2026-01-02", "status": "pending"}
    key = connector._deferred_window_key(record["start"], record["end"])
    residual = DeferredPostWindow("2026-01-02", "2026-01-02", reason)
    connector.client.get_posts = MagicMock(return_value=PostBatch([], [residual]))
    cycle = connector._collect_cycle(
        datetime(2026, 1, 1, tzinfo=timezone.utc),
        datetime(2026, 1, 2, tzinfo=timezone.utc),
        {},
        deferred_windows={key: record},
    )
    assert connector.client.get_posts.call_count == 1
    assert cycle.deferred_windows == [residual]


def test_first_real_claim_failure_starts_age_after_capacity_wait():
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    capacity = connector._claim_retry_record(
        post, ["request-budget"], None, attempted=False
    )
    assert capacity["first_failed_at"] is None
    # Older state may contain a deferral timestamp despite zero failures.
    capacity["first_failed_at"] = (
        datetime.now(timezone.utc) - timedelta(days=2)
    ).isoformat()
    failed = connector._claim_retry_record(post, ["detail"], capacity)
    assert failed["status"] == "pending"
    assert failed["attempts"] == 1
    assert datetime.fromisoformat(failed["first_failed_at"]) > datetime.now(
        timezone.utc
    ) - timedelta(minutes=1)


@pytest.mark.parametrize(
    "invalid_timestamp", [None, "not-a-timestamp", 123, "0001-01-01T00:00:00+14:00"]
)
def test_unattempted_claim_sanitizes_invalid_prior_failure_timestamp(invalid_timestamp):
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    previous = connector._claim_retry_record(post, ["detail"], None)
    previous["first_failed_at"] = invalid_timestamp
    record = connector._claim_retry_record(
        post, ["request-budget"], previous, attempted=False
    )
    assert datetime.fromisoformat(record["first_failed_at"]) > datetime.now(
        timezone.utc
    ) - timedelta(minutes=1)
    assert record["attempts"] == 1
    assert record["status"] == "pending"

    key = connector._claim_state_key_from_post(post)
    connector.helper.get_state.return_value = {
        "claims": {"pending_claims": {key: record}}
    }
    restored = connector._load_state()["claims"]["pending_claims"]
    assert restored[key]["first_failed_at"] == record["first_failed_at"]
    repeated = connector._claim_retry_record(
        post, ["request-budget"], restored[key], attempted=False
    )
    assert repeated["first_failed_at"] == record["first_failed_at"]
    repeated["first_failed_at"] = (
        datetime.now(timezone.utc) - timedelta(days=2)
    ).isoformat()
    assert (
        connector._claim_retry_record(
            post, ["request-budget"], repeated, attempted=False
        )["status"]
        == "blocked"
    )


def test_window_capacity_age_starts_with_first_real_failure_and_restores():
    connector = make_connector(max_claim_retries=3, retry_max_age_days=1)
    now = datetime.now(timezone.utc)
    capacity_window = DeferredPostWindow(
        "2026-01-01", "2026-01-01", connector.REQUEST_BUDGET_WINDOW_REASON
    )
    key = connector._deferred_window_key(capacity_window.start, capacity_window.end)
    state = connector._next_deferred_windows(
        {},
        CollectionCycle([], [], {}, deferred_windows=[capacity_window]),
        now - timedelta(days=2),
    )
    assert state[key]["first_failed_at"] is None
    connector.helper.get_state.return_value = {"claims": {"deferred_windows": state}}
    loaded = connector._load_state()["claims"]["deferred_windows"]
    assert loaded[key]["first_failed_at"] is None
    failure = DeferredPostWindow(
        capacity_window.start, capacity_window.end, "RansomLookPostWindowTooLarge"
    )
    failed = connector._next_deferred_windows(
        loaded, CollectionCycle([], [], {}, deferred_windows=[failure]), now
    )
    assert failed[key]["status"] == "pending"
    assert failed[key]["attempts"] == 1
    assert failed[key]["first_failed_at"] == now.isoformat()


@pytest.mark.parametrize(
    "prior_status,prior_attempts,expected_status",
    [("pending", 1, "pending"), ("blocked", 1, "blocked"), ("pending", 2, "blocked")],
)
def test_deferred_failure_with_overflow_timestamp_preserves_terminal_status(
    prior_status, prior_attempts, expected_status
):
    connector = make_connector(max_claim_retries=3)
    now = datetime.now(timezone.utc)
    window = DeferredPostWindow("2026-01-01", "2026-01-01", "source failure")
    key = connector._deferred_window_key(window.start, window.end)
    previous = {
        "start": window.start,
        "end": window.end,
        "reason": "source failure",
        "attempts": prior_attempts,
        "first_failed_at": "0001-01-01T00:00:00+14:00",
        "status": prior_status,
    }
    state = connector._next_deferred_windows(
        {key: previous}, CollectionCycle([], [], {}, deferred_windows=[window]), now
    )
    assert state[key]["status"] == expected_status
    assert state[key]["attempts"] == min(prior_attempts + 1, 3)
    assert state[key]["first_failed_at"] == now.isoformat()


def test_subdivided_window_does_not_inherit_parent_failures():
    connector = make_connector(max_claim_retries=2, retry_max_age_days=1)
    now = datetime.now(timezone.utc)
    parent = {
        "start": "2026-01-01",
        "end": "2026-01-02",
        "status": "pending",
        "attempts": 1,
        "first_failed_at": (now - timedelta(days=2)).isoformat(),
    }
    parent_key = connector._deferred_window_key(parent["start"], parent["end"])
    child = DeferredPostWindow(
        "2026-01-01", "2026-01-01", "RansomLookPostWindowTooLarge"
    )
    child_key = connector._deferred_window_key(child.start, child.end)
    cycle = CollectionCycle(
        [],
        [],
        {},
        deferred_windows=[child],
        resolved_deferred_keys={parent_key},
        deferred_window_metadata={child_key: parent},
    )
    state = connector._next_deferred_windows({parent_key: parent}, cycle, now)
    assert state[child_key]["attempts"] == 1
    assert state[child_key]["status"] == "pending"
    assert state[child_key]["first_failed_at"] == now.isoformat()


def test_capacity_windows_coalesce_without_losing_failure_metadata():
    connector = make_connector(max_pending_claims=4)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    windows = [
        DeferredPostWindow("2026-01-01", "2026-01-02", reason),
        DeferredPostWindow("2026-01-02", "2026-01-04", reason),
        DeferredPostWindow("2026-01-05", "2026-01-05", reason),
        DeferredPostWindow("2026-01-07", "2026-01-07", reason),
        DeferredPostWindow("2026-01-08", "2026-01-08", "source failure"),
    ]
    cycle = CollectionCycle([], [], {}, deferred_windows=windows)
    state = connector._next_deferred_windows({}, cycle, datetime.now(timezone.utc))
    merged = state[connector._deferred_window_key("2026-01-01", "2026-01-05")]
    assert merged["attempts"] == 0 and merged["first_failed_at"] is None
    assert connector._deferred_window_key("2026-01-07", "2026-01-07") in state
    assert (
        state[connector._deferred_window_key("2026-01-08", "2026-01-08")]["attempts"]
        == 1
    )
    assert len(state) == 3


def test_capacity_windows_remain_separate_when_within_limit():
    connector = make_connector(max_pending_claims=2)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    windows = [
        DeferredPostWindow(day, day, reason) for day in ("2026-01-01", "2026-01-02")
    ]
    state = connector._next_deferred_windows(
        {},
        CollectionCycle([], [], {}, deferred_windows=windows),
        datetime.now(timezone.utc),
    )
    assert len(state) == 2
    assert {(r["start"], r["end"]) for r in state.values()} == {
        ("2026-01-01", "2026-01-01"),
        ("2026-01-02", "2026-01-02"),
    }


def test_blocked_windows_do_not_force_pending_children_to_merge():
    connector = make_connector(max_pending_claims=2)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    blocked = {
        "start": "2026-01-10",
        "end": "2026-01-10",
        "reason": "source failure",
        "attempts": 1,
        "first_failed_at": None,
        "status": "blocked",
    }
    windows = [
        DeferredPostWindow(day, day, reason) for day in ("2026-01-01", "2026-01-02")
    ]
    state = connector._next_deferred_windows(
        {"blocked": blocked},
        CollectionCycle([], [], {}, deferred_windows=windows),
        datetime.now(timezone.utc),
    )
    assert {(r["start"], r["end"]) for r in state.values()} == {
        ("2026-01-01", "2026-01-01"),
        ("2026-01-02", "2026-01-02"),
    }


@pytest.mark.parametrize("attempts", [0, "0", "00"])
def test_zero_attempt_windows_survive_loading_and_coalesce(attempts):
    connector = make_connector(max_pending_claims=1)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    records = {
        day: {
            "start": day,
            "end": day,
            "reason": reason,
            "attempts": attempts,
            "first_failed_at": None,
            "status": "pending",
        }
        for day in ("2026-01-01", "2026-01-02")
    }
    connector.helper.get_state.return_value = {"claims": {"deferred_windows": records}}

    loaded = connector._load_state()["claims"]["deferred_windows"]
    assert len(loaded) == 1
    assert all(record["attempts"] == 0 for record in loaded.values())

    merged = connector._next_deferred_windows(
        loaded, CollectionCycle([], [], {}), datetime.now(timezone.utc)
    )
    assert len(merged) == 1
    record = next(iter(merged.values()))
    assert (record["start"], record["end"], record["attempts"]) == (
        "2026-01-01",
        "2026-01-02",
        0,
    )
    connector.helper.get_state.return_value = {"claims": {"deferred_windows": merged}}
    assert connector._load_state()["claims"]["deferred_windows"] == merged


def test_capacity_coalescing_accepts_unloaded_string_zero_attempts():
    connector = make_connector(max_pending_claims=1)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    records = {
        day: {
            "start": day,
            "end": day,
            "reason": reason,
            "attempts": "0",
            "status": "pending",
        }
        for day in ("2026-01-01", "2026-01-02")
    }
    merged = connector._next_deferred_windows(
        records, CollectionCycle([], [], {}), datetime.now(timezone.utc)
    )
    assert len(merged) == 1
    record = next(iter(merged.values()))
    assert (record["start"], record["end"], record["attempts"]) == (
        "2026-01-01",
        "2026-01-02",
        0,
    )


@pytest.mark.parametrize(
    "attempts", [True, "invalid", "-1", -1, 1.5, 101, "101", "9" * 5000]
)
def test_legacy_zero_support_does_not_accept_other_invalid_attempts(attempts):
    connector = make_connector(max_pending_claims=2)
    record = {
        "start": "2026-01-01",
        "end": "2026-01-01",
        "reason": connector.REQUEST_BUDGET_WINDOW_REASON,
        "attempts": attempts,
        "first_failed_at": None,
        "status": "pending",
    }
    connector.helper.get_state.return_value = {
        "claims": {"deferred_windows": {"invalid": record}}
    }

    assert not connector._load_state()["claims"]["deferred_windows"]


@pytest.mark.parametrize(
    "attempts, expected_status", [("1", "pending"), ("3", "blocked")]
)
def test_numeric_attempt_strings_preserve_retry_history(attempts, expected_status):
    connector = make_connector(max_claim_retries=3, max_enrichment_retries=3)
    first_failed_at = "2026-01-01T00:00:00+00:00"
    post = {
        "group_name": "akira",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    claim = connector._claim_retry_record(post, ["detail"], None)
    claim.update(attempts=attempts, first_failed_at=first_failed_at, status="pending")
    window = {
        "start": "2026-01-01",
        "end": "2026-01-01",
        "reason": "source failure",
        "attempts": attempts,
        "first_failed_at": first_failed_at,
        "status": "pending",
    }
    group = {
        "name": "akira",
        "attempts": attempts,
        "first_failed_at": first_failed_at,
        "status": "pending",
    }
    connector.helper.get_state.return_value = {
        "claims": {
            "pending_claims": {"claim": claim},
            "deferred_windows": {"window": window},
        },
        "enrichment": {"pending_groups": {"group": group}},
    }

    state = connector._load_state()
    records = [
        next(iter(state["claims"]["pending_claims"].values())),
        next(iter(state["claims"]["deferred_windows"].values())),
        state["enrichment"]["pending_groups"]["group"],
    ]
    for record in records:
        assert record["attempts"] == int(attempts)
        assert record["first_failed_at"] == first_failed_at
        assert record["status"] == expected_status

    connector.helper.get_state.return_value = state
    assert connector._load_state() == state


def test_coalescing_does_not_merge_positive_string_attempts():
    connector = make_connector(max_pending_claims=3)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    records = {
        day: {
            "start": day,
            "end": day,
            "reason": reason,
            "attempts": attempts,
            "first_failed_at": "2026-01-01T00:00:00+00:00",
            "status": "pending",
        }
        for day, attempts in (("2026-01-01", "1"), ("2026-01-02", "0"))
    }
    state = connector._next_deferred_windows(
        records, CollectionCycle([], [], {}), datetime.now(timezone.utc)
    )
    assert len(state) == 2
    assert state["2026-01-01"]["attempts"] == 1
    assert state["2026-01-01"]["first_failed_at"] == "2026-01-01T00:00:00+00:00"


def test_capacity_coalescing_preserves_colliding_failure_window():
    connector = make_connector(max_pending_claims=3)
    now = datetime.now(timezone.utc)
    parent_key = connector._deferred_window_key("2026-01-01", "2026-01-02")
    parent = {
        "start": "2026-01-01",
        "end": "2026-01-02",
        "reason": "source failure",
        "attempts": 1,
        "first_failed_at": now.isoformat(),
        "status": "pending",
    }
    windows = [
        DeferredPostWindow(day, day, connector.REQUEST_BUDGET_WINDOW_REASON)
        for day in ("2026-01-01", "2026-01-02")
    ]
    state = connector._next_deferred_windows(
        {parent_key: parent}, CollectionCycle([], [], {}, deferred_windows=windows), now
    )
    assert state[parent_key] == parent
    assert len(state) == 3


def test_capacity_coalescing_preserves_legacy_timestamp_utc_dates():
    connector = make_connector(max_pending_claims=1)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    records = {
        "legacy": {
            "start": "2026-01-01T23:00:00-02:00",
            "end": "2026-01-01T23:00:00-02:00",
            "reason": reason,
            "attempts": 0,
            "status": "pending",
        },
        "canonical": {
            "start": "2026-01-03",
            "end": "2026-01-03",
            "reason": reason,
            "attempts": 0,
            "status": "pending",
        },
    }
    state = connector._next_deferred_windows(
        records, CollectionCycle([], [], {}), datetime.now(timezone.utc)
    )
    merged = state[connector._deferred_window_key("2026-01-02", "2026-01-03")]
    assert (merged["start"], merged["end"]) == ("2026-01-02", "2026-01-03")
    assert len(state) == 1


@pytest.mark.parametrize("field", ["start", "end"])
def test_capacity_coalescing_preserves_overflowing_window(field):
    connector = make_connector(max_pending_claims=2)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    invalid = {
        "start": "2026-01-01",
        "end": "2026-01-01",
        "reason": reason,
        "attempts": 0,
        "status": "pending",
    }
    invalid[field] = "0001-01-01T00:00:00+14:00"
    records = {
        "invalid": invalid,
        "first": {**invalid, "start": "2026-01-02", "end": "2026-01-02"},
        "second": {**invalid, "start": "2026-01-03", "end": "2026-01-03"},
    }

    state = connector._next_deferred_windows(
        records, CollectionCycle([], [], {}), datetime.now(timezone.utc)
    )

    assert state["invalid"] == invalid
    merged = state[connector._deferred_window_key("2026-01-02", "2026-01-03")]
    assert (merged["start"], merged["end"]) == ("2026-01-02", "2026-01-03")
    assert len(state) == 2


@pytest.mark.parametrize("request_first", [False, True])
def test_mixed_capacity_windows_coalesce_with_request_budget_reason(request_first):
    connector = make_connector(max_pending_claims=1)
    request_reason = connector.REQUEST_BUDGET_WINDOW_REASON
    record_reason = "post collection record budget exhausted"
    reasons = (
        (request_reason, record_reason)
        if request_first
        else (record_reason, request_reason)
    )
    windows = [
        DeferredPostWindow("2026-01-01", "2026-01-01", reasons[0]),
        DeferredPostWindow("2026-01-02", "2026-01-02", reasons[1]),
    ]
    state = connector._next_deferred_windows(
        {},
        CollectionCycle([], [], {}, deferred_windows=windows),
        datetime.now(timezone.utc),
    )
    record = state[connector._deferred_window_key("2026-01-01", "2026-01-02")]
    assert len(state) == 1
    assert record["reason"] == request_reason
    assert record["status"] == "pending"
    assert record["attempts"] == 0
    assert record["first_failed_at"] is None


def test_recovery_drains_deferred_ranges_before_repeating_normal_window():
    connector = make_connector()
    connector._recovery = MagicMock()
    record = {"start": "2026-01-02", "end": "2026-01-02", "status": "pending"}
    key = connector._deferred_window_key(record["start"], record["end"])
    connector.client.get_posts = MagicMock(return_value=PostBatch([], []))
    cycle = connector._collect_cycle(
        datetime(2026, 1, 1, tzinfo=timezone.utc),
        datetime(2026, 1, 7, tzinfo=timezone.utc),
        {},
        deferred_windows={key: record},
    )
    assert connector.client.get_posts.call_count == 1
    assert cycle.resolved_deferred_keys == {key}
    assert not cycle.deferred_windows


def test_disjoint_capacity_windows_fail_before_discarding_pending_work():
    connector = make_connector(max_pending_claims=1)
    reason = connector.REQUEST_BUDGET_WINDOW_REASON
    windows = [
        DeferredPostWindow("2026-01-01", "2026-01-01", reason),
        DeferredPostWindow("2026-01-03", "2026-01-03", reason),
    ]
    with pytest.raises(
        RecoveryCapacityError, match=r"windows exceed.*pending=2, limit=1"
    ):
        connector._next_deferred_windows(
            {},
            CollectionCycle([], [], {}, deferred_windows=windows),
            datetime.now(timezone.utc),
        )
    connector.helper.connector_logger.warning.assert_any_call(
        "RansomLook deferred window capacity exhausted",
        {"limit": 1, "pending_windows": 2},
    )


@pytest.mark.parametrize("state_limit", [1, 2])
def test_subdivision_budget_retains_child_ranges_or_fails_visibly(state_limit):
    connector = make_connector(
        max_pending_claims=state_limit,
        max_pages_per_endpoint=1,
        max_records_per_endpoint=1,
    )
    rows = [
        {
            "group_name": "group",
            "post_title": f"Day {day}",
            "discovered": f"2026-01-0{day}T00:00:00Z",
        }
        for day in (1, 2)
    ]

    def get(_path, **kwargs):
        params = kwargs["params"]
        return [
            row
            for row in rows
            if params["from"] <= row["discovered"][:10] <= params["to"]
        ]

    connector.client._get = MagicMock(side_effect=get)
    connector.client.begin_run()
    batch = connector.client.get_posts(
        datetime(2026, 1, 1, tzinfo=timezone.utc),
        datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    assert len(batch.deferred_windows) == 2
    cycle = CollectionCycle([], [], {}, deferred_windows=batch.deferred_windows)
    if state_limit == 1:
        with pytest.raises(RecoveryCapacityError, match="windows exceed"):
            connector._next_deferred_windows({}, cycle, datetime.now(timezone.utc))
        return
    state = connector._next_deferred_windows({}, cycle, datetime.now(timezone.utc))
    assert {(record["start"], record["end"]) for record in state.values()} == {
        ("2026-01-01", "2026-01-01"),
        ("2026-01-02", "2026-01-02"),
    }
    for record in state.values():
        connector.client.begin_run()
        child = connector.client.get_posts(
            connector.converter.parse_timestamp(record["start"]),
            connector.converter.parse_timestamp(record["end"]),
        )
        assert len(child.posts) == 1 and not child.deferred_windows
