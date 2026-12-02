"""Progress controls for bounded retry state during a replay window."""

from copy import deepcopy
from datetime import datetime, timezone
from types import MethodType, SimpleNamespace

import connector.connector as coordinator
import pytest
from connector.api_client import (
    DeferredPostWindow,
    PostBatch,
    RansomLookAPIClient,
    RansomLookCycleBudgetExhausted,
)
from connector.recovery import RecoveryState, RecoveryStateError

from .test_connector import make_connector


class Clock(datetime):
    current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)

    @classmethod
    def now(cls, tz=None):
        return cls.current if tz else cls.current.replace(tzinfo=None)


@pytest.fixture
def overflow_source(monkeypatch):
    monkeypatch.setattr(coordinator, "datetime", Clock)
    Clock.current = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
    rows = [
        {
            "group_name": "group",
            "post_title": f"Victim {number:02}",
            "discovered": "2026-11-20T00:00:00Z",
            "revision": "original",
        }
        for number in range(20)
    ]
    requests = []
    deliveries = []
    state = {"value": None}
    detail_revisions = {}

    def create_connector():
        connector = make_connector(
            enrich_actor_profiles=False,
            import_post_evidence=False,
            import_location_evidence=False,
            import_torrents=False,
            import_leaks=False,
            import_analyses=False,
            import_notes=False,
            import_wallets=False,
            import_infrastructure=False,
            max_requests_per_run=10,
            max_pending_claims=1,
            replay_window_days=0,
        )
        connector.client.get_post = MethodType(
            RansomLookAPIClient.get_post, connector.client
        )
        connector.helper.get_state.side_effect = lambda: deepcopy(state["value"])
        connector.helper.set_state.side_effect = lambda value: state.update(
            value=deepcopy(value)
        )

        def get(path, **kwargs):
            connector.client._consume_attempt()
            params = kwargs.get("params") or {}
            requests.append((path, deepcopy(params)))
            if path == "posts":
                return [
                    deepcopy(row)
                    for row in rows
                    if params["from"] <= row["discovered"][:10] <= params["to"]
                ]
            if path.startswith("group/"):
                return [{}, []]
            if path.startswith("post/"):
                row = next(row for row in rows if row["post_title"] == params["title"])
                revision = detail_revisions.get(params["title"], row["revision"])
                return {"description": f"detail {revision}"}
            raise AssertionError(f"Unexpected synthetic source route: {path}")

        connector.client._get = get

        def deliver(objects, _name):
            deliveries.extend(obj for obj in objects if obj.type == "report")
            return None, 1

        connector._deliver_objects = deliver
        return connector

    return (
        create_connector(),
        rows,
        requests,
        deliveries,
        state,
        create_connector,
        detail_revisions,
    )


def test_overflow_advances_past_successful_claims(overflow_source):
    connector, rows, _requests, deliveries, _state, _restart, _details = overflow_source
    expected = {row["post_title"] for row in rows}
    for _ in range(24):
        connector.process_message()
        delivered = {report.name.rsplit(" - ", 1)[-1] for report in deliveries}
        if delivered == expected:
            break

    assert delivered == expected


def test_overflow_rechecks_changed_indexed_claim(overflow_source):
    connector, rows, requests, deliveries, _state, _restart, _details = overflow_source
    connector.process_message()
    assert deliveries
    title = deliveries[0].name.rsplit(" - ", 1)[-1]
    next(row for row in rows if row["post_title"] == title)["revision"] = "changed"
    before = sum(
        path.startswith("post/") and params["title"] == title
        for path, params in requests
    )

    for _ in range(24):
        connector.process_message()
        if any(
            report.name.endswith(title) and "detail changed" in report.description
            for report in deliveries
        ):
            break

    assert (
        sum(
            path.startswith("post/") and params["title"] == title
            for path, params in requests
        )
        > before
    )
    assert any(
        report.name.endswith(title) and "detail changed" in report.description
        for report in deliveries
    )


def test_overflow_recovers_after_restart_each_cycle(overflow_source):
    connector, rows, _requests, deliveries, state, restart, _details = overflow_source
    expected = {row["post_title"] for row in rows}
    for _ in range(48):
        connector.process_message()
        assert state["value"] is not None
        delivered = {report.name.rsplit(" - ", 1)[-1] for report in deliveries}
        if delivered == expected:
            break
        connector = restart()

    assert delivered == expected


def test_failed_delivery_does_not_commit_recovery_progress(
    overflow_source, monkeypatch
):
    connector, _rows, _requests, deliveries, state, _restart, _details = overflow_source
    connector.process_message()
    persisted_before = deepcopy(state["value"])
    recovery_before = persisted_before["claims"]["recovery"]
    assert recovery_before["receipts"]
    assert not persisted_before["claims"].get("last_successful_run")

    original_deliver = connector._deliver_objects
    attempted_titles = set()

    def fail_delivery(objects, _name):
        attempted_titles.update(
            obj.name.rsplit(" - ", 1)[-1] for obj in objects if obj.type == "report"
        )
        raise RuntimeError("synthetic delivery failure")

    monkeypatch.setattr(connector, "_deliver_objects", fail_delivery)
    with pytest.raises(RuntimeError, match="synthetic delivery failure"):
        connector.process_message()
    assert attempted_titles
    assert state["value"] == persisted_before
    assert connector._recovery.export() == recovery_before

    monkeypatch.setattr(connector, "_deliver_objects", original_deliver)
    delivered_before = len(deliveries)
    connector.process_message()
    retried_titles = {
        report.name.rsplit(" - ", 1)[-1] for report in deliveries[delivered_before:]
    }
    assert attempted_titles <= retried_titles
    assert len(state["value"]["claims"]["recovery"]["receipts"]) > len(
        recovery_before["receipts"]
    )


def test_recovery_and_connector_state_are_loaded_once_per_run(
    overflow_source, monkeypatch
):
    connector, _rows, _requests, _deliveries, _state, _restart, _details = (
        overflow_source
    )
    connector.process_message()
    original_load = connector._load_state
    state_loads = []

    def load_state():
        state_loads.append(None)
        return original_load()

    original_recovery_load = RecoveryState.load
    recovery_loads = []

    def load_recovery(*args):
        recovery_loads.append(None)
        return original_recovery_load(*args)

    monkeypatch.setattr(connector, "_load_state", load_state)
    monkeypatch.setattr(RecoveryState, "load", load_recovery)
    connector.process_message()
    assert len(state_loads) == 1
    assert len(recovery_loads) == 1


def test_invalid_recovery_receipt_is_rejected_before_delivery(
    overflow_source, monkeypatch
):
    connector, _rows, _requests, deliveries, _state, _restart, _details = (
        overflow_source
    )
    original_collect = connector._collect_cycle

    def collect_with_invalid_receipt(*args):
        cycle = original_collect(*args)
        key = next(iter(cycle.processed_claim_keys))
        cycle.claim_fingerprints[key] = "invalid"
        return cycle

    monkeypatch.setattr(connector, "_collect_cycle", collect_with_invalid_receipt)
    with pytest.raises(RecoveryStateError, match="Invalid delivered"):
        connector.process_message()
    assert not deliveries


def test_overflow_includes_late_claim_before_cursor_advances(overflow_source):
    connector, rows, _requests, deliveries, state, _restart, _details = overflow_source
    for row in rows:
        row["discovered"] = "2026-11-20T12:00:00Z"
    connector.process_message()
    assert deliveries
    late = {
        "group_name": "group",
        "post_title": "Late arrival",
        "discovered": "2026-11-20T00:00:00Z",
        "revision": "original",
    }
    rows.insert(0, late)
    expected = {row["post_title"] for row in rows}

    for _ in range(48):
        connector.process_message()
        delivered = {report.name.rsplit(" - ", 1)[-1] for report in deliveries}
        cursor = state["value"]["claims"].get("last_successful_run")
        if cursor and cursor[:10] > late["discovered"][:10]:
            assert delivered == expected
            break
    else:
        pytest.fail("Claims cursor did not advance after recovering the window")


def test_historical_deferred_overflow_is_recovered_before_cursor_advances(
    overflow_source, monkeypatch
):
    connector, rows, _requests, deliveries, state, restart, _details = overflow_source
    monkeypatch.setattr(
        Clock, "current", datetime(2026, 11, 29, 12, tzinfo=timezone.utc)
    )
    window = {
        "start": "2026-11-20",
        "end": "2026-11-20",
        "reason": "post collection record budget exhausted",
        "attempts": 0,
        "first_failed_at": None,
        "status": "pending",
    }
    key = connector._deferred_window_key(window["start"], window["end"])
    state["value"] = {
        "claims": {
            "last_successful_run": "2026-11-23T00:00:00+00:00",
            "deferred_windows": {key: window},
        }
    }
    expected = {row["post_title"] for row in rows}
    for _ in range(48):
        connector.process_message()
        if (
            state["value"]["claims"]["last_successful_run"]
            > "2026-11-23T00:00:00+00:00"
        ):
            delivered = {report.name.rsplit(" - ", 1)[-1] for report in deliveries}
            assert delivered == expected
            break
        connector = restart()
    else:
        pytest.fail("Claims cursor did not advance after historical recovery")


def test_refresh_overflow_rescans_before_advancing_after_deferred_range(
    overflow_source,
):
    connector, rows, _requests, deliveries, state, restart, _details = overflow_source
    rows[:] = rows[:4]
    rows.append(
        {
            **rows[0],
            "post_title": "Later victim",
            "discovered": "2026-11-21T00:00:00Z",
        }
    )

    def configure(instance):
        instance.config = instance.config.model_copy(
            update={
                "ransomlook": instance.config.ransomlook.model_copy(
                    update={"max_records_per_endpoint": 4}
                )
            }
        )
        instance.client.max_records = 4
        instance.client.max_requests_per_run = 4
        instance.client._POST_WINDOW_DAYS = 1
        return instance

    connector = configure(connector)
    start = datetime(2026, 11, 20, tzinfo=timezone.utc)
    end = Clock.current
    recovery = RecoveryState.create(
        connector._cache_namespace(), start, end, connector.FETCH_CACHE_MAX_ENTRIES
    )
    recovery.begin_refresh()
    window = {
        "start": "2026-11-20",
        "end": "2026-11-21",
        "reason": "post collection record budget exhausted",
        "attempts": 0,
        "first_failed_at": None,
        "status": "pending",
    }
    key = connector._deferred_window_key(window["start"], window["end"])
    state["value"] = {
        "claims": {"recovery": recovery.export(), "deferred_windows": {key: window}}
    }

    connector.process_message()
    assert connector.metrics.retry_state_evictions > 0
    assert state["value"]["claims"]["deferred_windows"]
    assert state["value"]["claims"]["recovery"]["resweep_required"]

    expected = {row["post_title"] for row in rows}
    for _ in range(30):
        connector = configure(restart())
        connector.process_message()
        if state["value"]["claims"].get("last_successful_run"):
            delivered = {report.name.rsplit(" - ", 1)[-1] for report in deliveries}
            assert delivered == expected
            break
    else:
        pytest.fail("Claims cursor did not advance after recovering the window")


def test_completed_full_scan_satisfies_persisted_resweep(overflow_source):
    connector, rows, requests, deliveries, state, _restart, _details = overflow_source
    rows[:] = rows[:2]
    start = datetime(2026, 11, 20, tzinfo=timezone.utc)
    end = Clock.current
    recovery = RecoveryState.create(
        connector._cache_namespace(), start, end, connector.FETCH_CACHE_MAX_ENTRIES
    )
    recovery.begin_refresh()
    recovery.resweep_required = True
    state["value"] = {"claims": {"recovery": recovery.export()}}

    connector.process_message()

    claims = state["value"]["claims"]
    assert claims["last_successful_run"] == end.isoformat()
    assert "recovery" not in claims
    assert any(path == "posts" for path, _ in requests)
    assert {report.name.rsplit(" - ", 1)[-1] for report in deliveries} == {
        row["post_title"] for row in rows
    }


def test_retry_without_index_context_is_refreshed_before_cursor_advances(
    overflow_source, monkeypatch
):
    connector, rows, requests, deliveries, state, _restart, _details = overflow_source
    rows[:] = rows[:1]
    rows[0]["description"] = "description available only from the index"
    start = datetime(2026, 11, 20, tzinfo=timezone.utc)
    recovery = RecoveryState.create(
        connector._cache_namespace(),
        start,
        Clock.current,
        connector.FETCH_CACHE_MAX_ENTRIES,
    )
    recovery.begin_refresh()
    retry = connector._claim_retry_record(rows[0], ["budget"], None, attempted=False)
    key = connector._claim_state_key_from_post(rows[0])
    window = {
        "start": "2026-11-21",
        "end": "2026-11-21",
        "reason": "post collection record budget exhausted",
        "attempts": 0,
        "first_failed_at": None,
        "status": "pending",
    }
    window_key = connector._deferred_window_key(window["start"], window["end"])
    state["value"] = {
        "claims": {
            "recovery": recovery.export(),
            "pending_claims": {key: retry},
            "deferred_windows": {window_key: window},
        }
    }
    original_get = connector.client._get

    def get(path, **kwargs):
        if path.startswith("post/"):
            connector.client._consume_attempt()
            requests.append((path, kwargs.get("params") or {}))
            return {"id": "source-detail"}
        return original_get(path, **kwargs)

    monkeypatch.setattr(connector.client, "_get", get)
    connector.process_message()
    assert "recovery" in state["value"]["claims"]
    assert not state["value"]["claims"].get("last_successful_run")
    for _ in range(3):
        connector.process_message()
        if state["value"]["claims"].get("last_successful_run"):
            break
    assert state["value"]["claims"].get("last_successful_run")
    assert any(
        "description available only from the index" in report.description
        for report in deliveries
    )


def test_index_starvation_prioritizes_pending_on_next_run(overflow_source, monkeypatch):
    connector, rows, _requests, deliveries, state, _restart, _details = overflow_source
    rows[:] = rows[:1]
    recovery = RecoveryState.create(
        connector._cache_namespace(),
        datetime(2026, 11, 20, tzinfo=timezone.utc),
        Clock.current,
        connector.FETCH_CACHE_MAX_ENTRIES,
    )
    recovery.begin_refresh()
    retry = connector._claim_retry_record(rows[0], ["budget"], None, attempted=False)
    key = connector._claim_state_key_from_post(rows[0])
    window = {
        "start": "2026-11-20",
        "end": "2026-11-21",
        "reason": connector.REQUEST_BUDGET_WINDOW_REASON,
        "attempts": 0,
        "first_failed_at": None,
        "status": "pending",
    }
    window_key = connector._deferred_window_key(window["start"], window["end"])
    state["value"] = {
        "claims": {
            "recovery": recovery.export(),
            "pending_claims": {key: retry},
            "deferred_windows": {window_key: window},
        }
    }
    calls = []

    def consume_budget(*_args, **_kwargs):
        calls.append(1)
        for _ in range(connector.client.max_requests_per_run):
            connector.client._consume_attempt()
        return PostBatch(
            [], [DeferredPostWindow(window["start"], window["end"], window["reason"])]
        )

    monkeypatch.setattr(connector.client, "get_posts", consume_budget)
    connector.process_message()
    assert state["value"]["claims"]["recovery"]["prioritize_pending"]
    assert not deliveries

    connector.process_message()
    assert len(calls) == 1
    assert any(report.name.endswith(rows[0]["post_title"]) for report in deliveries)
    assert not state["value"]["claims"]["pending_claims"]


def test_index_starvation_starts_recovery_for_existing_retry(
    overflow_source, monkeypatch
):
    connector, rows, _requests, deliveries, state, _restart, _details = overflow_source
    rows[:] = rows[:1]
    retry = connector._claim_retry_record(rows[0], ["budget"], None, attempted=False)
    key = connector._claim_state_key_from_post(rows[0])
    state["value"] = {"claims": {"pending_claims": {key: retry}}}
    calls = []

    def consume_budget(*_args, **_kwargs):
        calls.append(1)
        for _ in range(connector.client.max_requests_per_run):
            connector.client._consume_attempt()
        raise RansomLookCycleBudgetExhausted("request-attempt budget exhausted")

    monkeypatch.setattr(connector.client, "get_posts", consume_budget)
    connector.process_message()
    assert state["value"]["claims"]["recovery"]["prioritize_pending"]
    assert not deliveries

    connector.process_message()
    assert len(calls) == 1
    assert any(report.name.endswith(rows[0]["post_title"]) for report in deliveries)


@pytest.mark.parametrize("phase", [None, "collect", "refresh"])
def test_older_pending_retry_is_rescanned_outside_original_recovery_window(
    overflow_source, monkeypatch, phase
):
    connector, rows, requests, deliveries, state, _restart, _details = overflow_source
    rows[:] = rows[:1]
    rows[0]["description"] = "older description available only from the index"
    recovery = RecoveryState.create(
        connector._cache_namespace(),
        datetime(2026, 11, 21, tzinfo=timezone.utc),
        Clock.current,
        connector.FETCH_CACHE_MAX_ENTRIES,
    )
    if phase == "refresh":
        recovery.begin_refresh()
    retry = connector._claim_retry_record(rows[0], ["budget"], None, attempted=False)
    key = connector._claim_state_key_from_post(rows[0])
    claims = {
        "last_successful_run": "2026-11-21T00:00:00+00:00",
        "pending_claims": {key: retry},
    }
    if phase is not None:
        claims["recovery"] = recovery.export()
    state["value"] = {"claims": claims}
    original_get = connector.client._get

    def get(path, **kwargs):
        if path.startswith("post/"):
            connector.client._consume_attempt()
            requests.append((path, kwargs.get("params") or {}))
            return {"id": "source-detail"}
        return original_get(path, **kwargs)

    monkeypatch.setattr(connector.client, "_get", get)
    connector.process_message()
    claims = state["value"]["claims"]
    assert claims["last_successful_run"] == "2026-11-21T00:00:00+00:00"
    assert claims["recovery"]["start"].startswith("2026-11-20")
    connector.process_message()
    assert state["value"]["claims"]["last_successful_run"] == Clock.current.isoformat()
    assert any(
        "older description available only from the index" in report.description
        for report in deliveries
    )


def test_new_eviction_rearms_resweep_after_full_scan(overflow_source):
    connector, _rows, _requests, _deliveries, state, _restart, _details = (
        overflow_source
    )
    start = datetime(2026, 11, 20, tzinfo=timezone.utc)
    recovery = RecoveryState.create(
        connector._cache_namespace(),
        start,
        Clock.current,
        connector.FETCH_CACHE_MAX_ENTRIES,
    )
    recovery.begin_refresh()
    recovery.resweep_required = True
    state["value"] = {"claims": {"recovery": recovery.export()}}

    connector.process_message()

    assert connector.metrics.retry_state_evictions > 0
    claims = state["value"]["claims"]
    assert not claims.get("last_successful_run")
    assert claims["recovery"]["resweep_required"]


@pytest.mark.parametrize("active_recovery", [False, True])
def test_load_eviction_is_preserved_if_source_defers(
    overflow_source, monkeypatch, active_recovery
):
    connector, rows, _requests, _deliveries, state, _restart, _details = overflow_source
    for row in rows[:2]:
        row["discovered"] = "2026-11-17T00:00:00Z"
    claims = {
        "last_successful_run": "2026-11-19T00:00:00+00:00",
        "pending_claims": {
            str(index): connector._claim_retry_record(row, ["budget"], None)
            for index, row in enumerate(rows[:2])
        },
    }
    if active_recovery:
        recovery = RecoveryState.create(
            connector._cache_namespace(),
            datetime(2026, 11, 20, tzinfo=timezone.utc),
            Clock.current,
            connector.FETCH_CACHE_MAX_ENTRIES,
        )
        recovery.begin_refresh()
        claims["recovery"] = recovery.export()
    state["value"] = {"claims": claims}
    response = SimpleNamespace(status_code=429, headers={})
    monkeypatch.setattr(
        connector.client,
        "_get",
        lambda *args, **kwargs: connector.client._defer_source(response, "posts"),
    )

    connector.process_message()

    saved = state["value"]
    assert "source_cooldown" in saved
    assert saved["claims"]["last_successful_run"] == claims["last_successful_run"]
    assert len(saved["claims"]["pending_claims"]) == 1
    recovery = saved["claims"]["recovery"]
    assert recovery["start"] == "2026-11-17T00:00:00+00:00"
    if active_recovery:
        assert recovery["phase"] == "refresh"
        assert recovery["resweep_required"]
    else:
        assert recovery["phase"] == "collect"


def test_overflow_refreshes_changed_detail_before_cursor_advances(overflow_source):
    connector, rows, _requests, deliveries, state, _restart, details = overflow_source
    connector.process_message()
    assert deliveries
    title = deliveries[0].name.rsplit(" - ", 1)[-1]
    details[title] = "changed without index update"
    expected = {row["post_title"] for row in rows}

    for _ in range(48):
        connector.process_message()
        cursor = state["value"]["claims"].get("last_successful_run")
        if cursor and cursor[:10] > rows[0]["discovered"][:10]:
            delivered = {report.name.rsplit(" - ", 1)[-1] for report in deliveries}
            assert delivered == expected
            assert any(
                report.name.endswith(title)
                and "detail changed without index update" in report.description
                for report in deliveries
            )
            break
    else:
        pytest.fail("Claims cursor did not advance after recovering the window")


def test_overflow_prefers_updated_index_over_stale_retry_context(
    overflow_source, monkeypatch
):
    connector, rows, _requests, _deliveries, state, _restart, _details = overflow_source
    for row in rows:
        row["website"] = "https://old.example"

    # Stop when the final sweep has processed at least half the claims and a
    # pending retry still carries the previous website in its saved context.
    for _ in range(48):
        connector.process_message()
        claims_state = state["value"]["claims"]
        recovery = claims_state.get("recovery") or {}
        refreshed = sum(
            receipt["phase"] == "refresh"
            for receipt in recovery.get("receipts", {}).values()
        )
        pending = list(claims_state.get("pending_claims", {}).values())
        if recovery.get("phase") == "refresh" and refreshed >= 10 and pending:
            break
    else:
        pytest.fail("Did not reach a partially completed recovery refresh")

    retry = pending[0]
    assert retry["context"]["website"] == "https://old.example"
    title = retry["post_title"]
    next(row for row in rows if row["post_title"] == title)[
        "website"
    ] = "https://new.example"
    seen_websites = []
    original = connector._create_claim_graph

    def capture(group, post, *args, **kwargs):
        if post["post_title"] == title:
            seen_websites.append(post.get("website"))
        return original(group, post, *args, **kwargs)

    monkeypatch.setattr(connector, "_create_claim_graph", capture)
    for _ in range(48):
        connector.process_message()
        cursor = state["value"]["claims"].get("last_successful_run")
        if cursor and cursor[:10] > "2026-11-20":
            break
    else:
        pytest.fail("Claims cursor did not advance after recovering the window")

    assert seen_websites
    assert seen_websites[0] == "https://new.example"
