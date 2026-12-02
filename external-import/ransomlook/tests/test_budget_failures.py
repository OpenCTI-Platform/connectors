"""Source failures must not be recorded as unattempted capacity deferrals."""

from copy import deepcopy
from unittest.mock import MagicMock

import pytest
from connector.api_client import (
    DeferredPostWindow,
    PostBatch,
    RansomLookCycleBudgetExhausted,
    RansomLookSourceDeferred,
)

from .test_connector import make_connector

# pylint: disable=unused-import
from .test_overflow_progress import overflow_source  # noqa: F401

# pylint: enable=unused-import


def test_duration_exhaustion_keeps_returned_index_and_deferred_work():
    connector = make_connector(enrich_actor_profiles=False)
    post = {
        "group_name": "group",
        "post_title": "claim",
        "discovered": "2026-01-01T00:00:00Z",
    }
    window = DeferredPostWindow("2026-01-02", "2026-01-02", "source failure")
    connector.client.get_posts = MagicMock(return_value=PostBatch([post], [window]))
    connector._try_get_group_data = MagicMock(
        side_effect=RansomLookCycleBudgetExhausted("duration")
    )
    connector.client.remaining_seconds = MagicMock(
        side_effect=RansomLookCycleBudgetExhausted("duration")
    )
    start = connector.converter.parse_timestamp("2026-01-01")
    end = connector.converter.parse_timestamp("2026-01-02")

    cycle = connector._collect_cycle(start, end, {})

    assert cycle.deferred_windows == [window]
    assert len(cycle.incomplete_claims) == 1


@pytest.mark.parametrize("failed_method", ["_try_get_group_data", "_get_post_data"])
@pytest.mark.parametrize("failure_kind", ["http", "transport"])
def test_source_failure_budget_exception_preserves_state(
    overflow_source, failed_method, failure_kind  # noqa: F811
):
    connector, _, _, deliveries, state, _, _ = overflow_source
    original = {"claims": {"last_successful_run": "2026-11-19T00:00:00+00:00"}}
    state["value"] = deepcopy(original)
    failure = RansomLookCycleBudgetExhausted("source failure exhausted deadline")
    if failure_kind == "http":
        failure.source_failure = True
    else:
        failure.transport_reason = "timeout"
    failing_call = MagicMock(side_effect=failure)
    setattr(connector, failed_method, failing_call)

    with pytest.raises(RansomLookCycleBudgetExhausted) as raised:
        connector.process_message()

    assert raised.value is failure
    failing_call.assert_called_once()
    assert state["value"] == original
    assert deliveries == []


@pytest.mark.parametrize("failed_method", ["_try_get_group_data", "_get_post_data"])
@pytest.mark.parametrize("failure_kind", ["http", "transport"])
def test_source_failure_preserves_previously_prepared_claims(
    overflow_source, monkeypatch, failed_method, failure_kind  # noqa: F811
):
    connector, rows, _, deliveries, state, _, _ = overflow_source
    rows[:] = [
        {**rows[0], "group_name": "a", "post_title": "healthy"},
        {**rows[1], "group_name": "b", "post_title": "failed"},
    ]
    failure = RansomLookCycleBudgetExhausted("source failure exhausted deadline")
    if failure_kind == "http":
        failure.source_failure = True
    else:
        failure.transport_reason = "timeout"
    original = getattr(connector, failed_method)

    def call(group, *args):
        if group == "b":
            raise failure
        return original(group, *args)

    monkeypatch.setattr(connector, failed_method, call)
    with pytest.raises(RansomLookCycleBudgetExhausted) as raised:
        connector.process_message()

    assert raised.value is failure
    assert any(report.name.endswith("healthy") for report in deliveries)
    pending = state["value"]["claims"]["pending_claims"]
    assert [record["post_title"] for record in pending.values()] == ["failed"]
    assert next(iter(pending.values()))["attempts"] == 1


def test_detail_failure_keeps_earlier_claim_in_same_group(
    overflow_source, monkeypatch  # noqa: F811
):
    connector, rows, _, deliveries, state, _, _ = overflow_source
    rows[:] = rows[:2]
    failure = RansomLookCycleBudgetExhausted("source failure exhausted deadline")
    failure.source_failure = True
    original = connector._get_post_data

    def get_post(group, title):
        if title == rows[1]["post_title"]:
            raise failure
        return original(group, title)

    monkeypatch.setattr(connector, "_get_post_data", get_post)
    with pytest.raises(RansomLookCycleBudgetExhausted):
        connector.process_message()

    assert any(report.name.endswith(rows[0]["post_title"]) for report in deliveries)
    pending = state["value"]["claims"]["pending_claims"]
    assert [record["post_title"] for record in pending.values()] == [
        rows[1]["post_title"]
    ]


def test_detail_failure_does_not_fetch_optional_profiles(
    overflow_source, monkeypatch  # noqa: F811
):
    connector, rows, _, deliveries, state, _, _ = overflow_source
    rows[:] = rows[:2]
    connector.config = connector.config.model_copy(
        update={
            "ransomlook": connector.config.ransomlook.model_copy(
                update={"enrich_actor_profiles": True, "import_notes": True}
            )
        }
    )
    connector._try_create_named_actor_profiles = MagicMock(return_value=({}, True))
    connector._try_create_group_notes = MagicMock(
        side_effect=RansomLookSourceDeferred("unexpected additional request")
    )
    failure = RansomLookCycleBudgetExhausted("source failure exhausted deadline")
    failure.source_failure = True
    original = connector._get_post_data

    def get_post(group, title):
        if title == rows[1]["post_title"]:
            raise failure
        return original(group, title)

    monkeypatch.setattr(connector, "_get_post_data", get_post)
    with pytest.raises(RansomLookCycleBudgetExhausted):
        connector.process_message()

    connector._try_create_group_notes.assert_not_called()
    assert deliveries
    assert state["value"]["claims"]["pending_claims"]
