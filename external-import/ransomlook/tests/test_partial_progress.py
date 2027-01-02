"""End-to-end regression coverage for interrupted source index collection."""

from copy import deepcopy
from datetime import datetime, timezone
from types import MethodType
from unittest.mock import MagicMock

import connector.connector as coordinator
import pytest
from connector.api_client import RansomLookAPIClient

from .test_connector import make_connector


class Clock(datetime):
    @classmethod
    def now(cls, tz=None):
        value = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
        return value if tz else value.replace(tzinfo=None)


def test_single_day_local_quota_recovers_after_pending_claim_is_processed(monkeypatch):
    """A temporary quota shortage must not turn a viable day into a dead letter."""
    monkeypatch.setattr(coordinator, "datetime", Clock)
    connector = make_connector(
        max_records_per_endpoint=2,
        max_pages_per_endpoint=100,
        max_requests_per_run=100,
        max_pending_claims=10,
        initial_history_days=7,
        replay_window_days=0,
        enrich_actor_profiles=False,
        import_post_evidence=False,
        import_location_evidence=False,
        import_torrents=False,
        import_leaks=False,
        import_analyses=False,
        import_notes=False,
        import_wallets=False,
        import_infrastructure=False,
        import_victim_websites=False,
    )
    connector.client.get_post = MethodType(
        RansomLookAPIClient.get_post, connector.client
    )
    rows = [
        {
            "group_name": "group",
            "post_title": f"Current {number}",
            "discovered": "2026-11-20T00:00:00Z",
        }
        for number in (1, 2)
    ]
    pending_post = {
        "group_name": "group",
        "post_title": "Pending",
        "discovered": "2026-11-19T00:00:00Z",
    }
    key = connector._claim_state_key_from_post(pending_post)
    pending = connector._claim_retry_record(pending_post, ["detail"], None)
    state = {"value": {"claims": {"pending_claims": {key: pending}}}}
    connector.helper.get_state.side_effect = lambda: deepcopy(state["value"])
    connector.helper.set_state.side_effect = lambda value: state.update(
        value=deepcopy(value)
    )
    delivered = set()

    def deliver(objects, _name):
        delivered.update(obj.name for obj in objects if obj.type == "report")
        return None, 1

    connector._deliver_objects = deliver

    def get(path, **kwargs):
        connector.client._consume_attempt()
        params = kwargs.get("params") or {}
        if path == "posts":
            return deepcopy(
                [
                    row
                    for row in rows
                    if params["from"] <= row["discovered"][:10] <= params["to"]
                ]
            )
        if path.startswith("group/"):
            return [{}, []]
        if path.startswith("post/"):
            return {"description": "synthetic claim detail"}
        pytest.fail(f"Unexpected source path: {path}")

    connector.client._get = MagicMock(side_effect=get)
    connector.process_message()

    assert any(name.endswith("Pending") for name in delivered)
    deferred = state["value"]["claims"]["deferred_windows"]
    assert any(
        record["reason"] == "post collection record budget exhausted"
        and record["status"] == "pending"
        and record["attempts"] == 0
        for record in deferred.values()
    )

    for _ in range(8):
        connector.process_message()
        claims = state["value"]["claims"]
        if (
            all(
                any(name.endswith(f"Current {number}") for name in delivered)
                for number in (1, 2)
            )
            and claims.get("last_successful_run")
            and not claims.get("pending_claims")
            and not claims.get("deferred_windows")
            and not claims.get("recovery")
        ):
            break
    else:
        pytest.fail("The temporarily quota-deferred claims did not progress")


def test_partial_index_exhaustion_preserves_work_and_later_runs_progress(monkeypatch):
    """Keep both discovered claims and unfinished dates after budget exhaustion."""
    monkeypatch.setattr(coordinator, "datetime", Clock)
    connector = make_connector(
        max_records_per_endpoint=2,
        max_pages_per_endpoint=100,
        max_requests_per_run=10,
        max_pending_claims=100,
        initial_history_days=7,
        replay_window_days=0,
        enrich_actor_profiles=False,
        import_post_evidence=False,
        import_location_evidence=False,
        import_torrents=False,
        import_leaks=False,
        import_analyses=False,
        import_notes=False,
        import_wallets=False,
        import_infrastructure=False,
        import_victim_websites=False,
    )
    connector.client.get_post = MethodType(
        RansomLookAPIClient.get_post, connector.client
    )
    days = (14, 16, 17, 18, 19, 20, 21)
    rows = [
        {
            "group_name": "group",
            "post_title": f"Day {day}",
            "discovered": f"2026-11-{day:02}T00:00:00Z",
        }
        for day in days
    ]
    state = {"value": None}
    connector.helper.get_state.side_effect = lambda: deepcopy(state["value"])
    connector.helper.set_state.side_effect = lambda value: state.update(
        value=deepcopy(value)
    )
    delivered = set()

    def deliver(objects, _name):
        delivered.update(obj.name for obj in objects if obj.type == "report")
        return None, 1

    connector._deliver_objects = deliver
    events = []
    exhausted = False

    def get(path, **kwargs):
        nonlocal exhausted
        connector.client._consume_attempt()
        params = kwargs.get("params") or {}
        events.append((path, dict(params)))
        if path == "posts":
            posts = [
                row
                for row in rows
                if params["from"] <= row["discovered"][:10] <= params["to"]
            ]
            if len(posts) == 1 and not exhausted:
                # Simulate the shared request budget ending as the first leaf
                # succeeds, leaving no source requests for claim details.
                connector.client.request_attempts = (
                    connector.client.max_requests_per_run
                )
                exhausted = True
            return deepcopy(posts)
        if path.startswith("group/"):
            return [{}, []]
        if path.startswith("post/"):
            return {"description": "synthetic claim detail"}
        pytest.fail(f"Unexpected source path: {path}")

    connector.client._get = MagicMock(side_effect=get)

    connector.process_message()
    assert exhausted
    assert state["value"] is not None
    assert not delivered
    claims = state["value"]["claims"]
    assert claims["pending_claims"] or claims["deferred_windows"]

    # Every day must eventually be deliverable when the source remains stable.
    expected = {f"RansomLook: group - Day {day}" for day in days}
    for _ in range(40):
        if delivered == expected:
            break
        connector.process_message()
    assert delivered == expected
    assert all(path in {"posts", "group/group", "post/group"} for path, _ in events)


@pytest.mark.parametrize("record_limit", [1, 2])
def test_bounded_deferred_state_eventually_recovers_every_date(
    monkeypatch, record_limit
):
    """Recover after restarts and capture late data before advancing the cursor."""
    monkeypatch.setattr(coordinator, "datetime", Clock)
    rows = [
        {
            "group_name": "group",
            "post_title": f"Day {day}",
            "discovered": f"2026-11-{day:02}T00:00:00Z",
        }
        for day in range(15, 22)
    ]
    state = {"value": None}
    delivered = set()
    index_requests = []

    def restart_connector():
        connector = make_connector(
            max_records_per_endpoint=record_limit,
            max_pages_per_endpoint=100,
            max_requests_per_run=10,
            max_pending_claims=1,
            initial_history_days=7,
            replay_window_days=0,
            enrich_actor_profiles=False,
            import_post_evidence=False,
            import_location_evidence=False,
            import_torrents=False,
            import_leaks=False,
            import_analyses=False,
            import_notes=False,
            import_wallets=False,
            import_infrastructure=False,
            import_victim_websites=False,
        )
        connector.client.get_post = MethodType(
            RansomLookAPIClient.get_post, connector.client
        )
        connector.helper.get_state.side_effect = lambda: deepcopy(state["value"])
        connector.helper.set_state.side_effect = lambda value: state.update(
            value=deepcopy(value)
        )
        connector._deliver_objects = lambda objects, _name: (
            delivered.update(obj.name for obj in objects if obj.type == "report"),
            1,
        )

        def get(path, **kwargs):
            connector.client._consume_attempt()
            params = kwargs.get("params") or {}
            if path == "posts":
                matches = [
                    row
                    for row in rows
                    if params["from"] <= row["discovered"][:10] <= params["to"]
                ]
                index_requests.append((params["from"], params["to"], len(matches)))
                return deepcopy(matches)
            if path.startswith("group/"):
                return [{}, []]
            if path.startswith("post/"):
                return {"description": "synthetic claim detail"}
            pytest.fail(f"Unexpected source path: {path}")

        connector.client._get = MagicMock(side_effect=get)
        return connector

    expected = {f"RansomLook: group - Day {day}" for day in range(14, 22)}
    phases = set()
    for _ in range(40):
        connector = restart_connector()
        connector.process_message()
        assert connector.client.request_attempts <= 10
        assert state["value"] is not None
        assert len(state["value"]["claims"]["pending_claims"]) <= 1
        assert len(state["value"]["claims"]["deferred_windows"]) <= 1
        claims = state["value"]["claims"]
        recovery = claims.get("recovery")
        if recovery:
            phases.add(recovery["phase"])
            assert not claims.get("last_successful_run")
        if len(rows) == 7:
            assert recovery and recovery["phase"] == "collect"
            assert any(
                start <= "2026-11-14" <= end and count <= record_limit
                for start, end, count in index_requests
            )
            # This date was already scanned empty; the refresh sweep must find it.
            rows.insert(
                0,
                {
                    "group_name": "group",
                    "post_title": "Day 14",
                    "discovered": "2026-11-14T00:00:00Z",
                },
            )
        if claims.get("last_successful_run"):
            assert delivered == expected
            break
    else:
        pytest.fail("Claims cursor did not advance after the recovery sweep")

    assert phases == {"collect", "refresh"}
    assert delivered == expected
