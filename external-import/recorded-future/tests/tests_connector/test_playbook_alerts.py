import datetime
from unittest.mock import MagicMock, patch

import pytest
import pytz
import requests
from rflib.pyrf import RecordedFutureApiClient
from rflib.rf_playbook_alerts import RecordedFuturePlaybookAlertConnector


def _build_client():
    client = RecordedFutureApiClient.__new__(RecordedFutureApiClient)
    client.helper = MagicMock()
    client.base_url = "https://api.test/"
    client.x_rf_token = "token"
    client.playbook_alerts_summaries = []
    client.session = MagicMock()
    client._header_response_control = MagicMock()
    client._data_control = MagicMock()
    return client


def _summary(alert_id, created_or_updated):
    return {
        "playbook_alert_id": alert_id,
        "priority": "High",
        created_or_updated: "2026-01-01T00:00:00Z",
        "category": "domain_abuse",
        "title": f"title {alert_id}",
    }


def _page(items, total, created_or_updated):
    response = MagicMock()
    response.json.return_value = {
        "counts": {"total": total, "returned": len(items)},
        "data": [_summary(i, created_or_updated) for i in items],
    }
    return response


# Scenario: the updated pass sends its own request, without the priority filter,
# and an alert returned by both passes is kept once
def test_get_playbook_id_runs_created_and_updated_passes():
    client = _build_client()
    post = client.session.post
    post.side_effect = [
        _page(["a1", "a2"], 2, "created"),
        _page(["a2", "a3"], 2, "updated"),
    ]

    client.get_playbook_id("domain_abuse", "from", "to", "High")

    bodies = [c.kwargs["json"] for c in post.call_args_list]
    assert [b["order_by"] for b in bodies] == ["created", "modified"]
    assert "created_range" in bodies[0] and "priority" in bodies[0]
    assert "updated_range" in bodies[1] and "priority" not in bodies[1]
    assert bodies[1]["from"] == 0
    ids = sorted(s.playbook_alert_id for s in client.playbook_alerts_summaries)
    assert ids == ["a1", "a2", "a3"]


# Scenario: a search failure is raised so the checkpoint is kept
def test_get_playbook_id_raises_on_api_error():
    client = _build_client()
    post = client.session.post
    post.return_value.raise_for_status.side_effect = RuntimeError("boom")

    with pytest.raises(RuntimeError):
        client.get_playbook_id("domain_abuse", "from", "to", "High")


def _build_connector(state, search_error=None):
    helper = MagicMock()
    helper.get_state.return_value = state
    api = MagicMock()
    api.get_playbook_id.side_effect = search_error
    api.playbook_alerts_summaries = []
    connector = RecordedFuturePlaybookAlertConnector.__new__(
        RecordedFuturePlaybookAlertConnector
    )
    connector.helper = helper
    connector.api_recorded_future = api
    connector.playbook_categories = ["domain_abuse"]
    connector.playbook_alert_priority_threshold = {"domain_abuse": "High"}
    connector.debug_var = False
    return connector


# Scenario: the checkpoint is the end of the search window, saved once
def test_run_saves_search_window_end_as_checkpoint():
    connector = _build_connector({"last_playbook_alerts_run_domain_abuse": "old"})
    fixed = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=pytz.UTC)

    with patch("rflib.rf_playbook_alerts.datetime.datetime") as dt:
        dt.now.return_value = fixed
        connector.run()

    kwargs = connector.api_recorded_future.get_playbook_id.call_args.kwargs
    assert kwargs["trigger_from"] == "old"
    assert kwargs["trigger_to"] == "2026-01-02T03:04:05"
    connector.helper.set_state.assert_called_once_with(
        {"last_playbook_alerts_run_domain_abuse": "2026-01-02T03:04:05"}
    )


# Scenario: the first run starts 24 hours before the run start, in UTC
def test_run_first_run_starts_one_day_before_in_utc():
    connector = _build_connector(None)
    fixed = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=pytz.UTC)

    with patch("rflib.rf_playbook_alerts.datetime.datetime") as dt:
        dt.now.return_value = fixed
        connector.run()

    kwargs = connector.api_recorded_future.get_playbook_id.call_args.kwargs
    assert kwargs["trigger_from"] == "2026-01-01T03:04:05"


# Scenario: when the search fails the old checkpoint is kept
def test_run_keeps_checkpoint_when_search_fails():
    connector = _build_connector(
        {"last_playbook_alerts_run_domain_abuse": "old"},
        search_error=RuntimeError("boom"),
    )

    connector.run()

    connector.helper.set_state.assert_not_called()


def _run_with_alert_error(error):
    summary = MagicMock(title="t", playbook_alert_id="a1", category="domain_abuse")
    connector = _build_connector({"last_playbook_alerts_run_domain_abuse": "old"})
    api = connector.api_recorded_future
    api.get_playbook_id.side_effect = lambda **_: setattr(
        api, "playbook_alerts_summaries", [summary]
    )
    api.get_complete_playbook_alert.side_effect = error
    connector.run()
    return connector


# Scenario: a temporary failure on an alert keeps the old checkpoint
def test_run_keeps_checkpoint_when_an_alert_fails_temporarily():
    connector = _run_with_alert_error(requests.exceptions.ConnectionError("down"))

    connector.helper.set_state.assert_not_called()


# Scenario: a permanent failure on an alert skips it and advances the checkpoint
def test_run_skips_alert_failing_permanently():
    connector = _run_with_alert_error(ValueError("bad alert"))

    connector.helper.set_state.assert_called_once()


@pytest.mark.parametrize(
    "error, raised",
    [
        (requests.exceptions.ConnectionError(), True),
        (requests.exceptions.HTTPError(response=MagicMock(status_code=503)), True),
        (requests.exceptions.HTTPError(response=MagicMock(status_code=404)), False),
    ],
)
def test_get_complete_playbook_alert_raises_only_temporary_errors(error, raised):
    client = _build_client()
    client.session.post.side_effect = error
    summary = MagicMock(category="domain_abuse", playbook_alert_id="a1")

    if raised:
        with pytest.raises(requests.exceptions.RequestException):
            client.get_complete_playbook_alert(summary)
    else:
        assert client.get_complete_playbook_alert(summary) is None


def _alert(priority):
    return {"data": {"panel_status": {"priority": priority}}}


# Scenario: an alert within the threshold never triggers an OpenCTI lookup
def test_alert_within_threshold_is_not_looked_up():
    connector = _build_connector({})
    connector.playbook_alert_priority_threshold = {"domain_abuse": "Moderate"}

    assert not connector._is_new_below_threshold(_alert("High"), "id", "domain_abuse")
    connector.helper.api.incident.read.assert_not_called()


# Scenario: an alert below the threshold is skipped only if its Incident is unknown
@pytest.mark.parametrize("existing, skipped", [(None, True), ({"id": "x"}, False)])
def test_alert_below_threshold_is_skipped_only_when_new(existing, skipped):
    connector = _build_connector({})
    connector.playbook_alert_priority_threshold = {"domain_abuse": "High"}
    connector.helper.api.incident.read.return_value = existing

    result = connector._is_new_below_threshold(
        _alert("Informational"), "incident--1", "domain_abuse"
    )

    assert result is skipped
    connector.helper.api.incident.read.assert_called_once_with(id="incident--1")


# Scenario: a failing lookup is treated as temporary so the checkpoint is kept
def test_lookup_failure_keeps_checkpoint():
    connector = _build_connector({"last_playbook_alerts_run_domain_abuse": "old"})
    connector.playbook_alert_priority_threshold = {"domain_abuse": "High"}
    connector.helper.api.incident.read.side_effect = RuntimeError("platform down")
    summary = MagicMock(title="t", playbook_alert_id="a1", category="domain_abuse")
    api = connector.api_recorded_future
    api.get_playbook_id.side_effect = lambda **_: setattr(
        api, "playbook_alerts_summaries", [summary]
    )
    api.get_complete_playbook_alert.return_value = {
        "data": {
            "panel_status": {"status": "New", "priority": "Informational"},
            "playbook_alert_id": "a1",
        }
    }

    with patch.object(
        RecordedFuturePlaybookAlertConnector,
        "create_incident_from_playbook_alert_domain_abuse",
        lambda self, alert: self._is_new_below_threshold(alert, "i", "domain_abuse"),
    ):
        connector.run()

    connector.helper.set_state.assert_not_called()


# Scenario: a first run that fails keeps its initial bound for the retry
def test_run_first_run_failure_persists_initial_bound():
    connector = _build_connector({}, search_error=RuntimeError("boom"))
    fixed = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=pytz.UTC)

    with patch("rflib.rf_playbook_alerts.datetime.datetime") as dt:
        dt.now.return_value = fixed
        connector.run()

    connector.helper.set_state.assert_called_once_with(
        {"last_playbook_alerts_run_domain_abuse": "2026-01-01T03:04:05"}
    )
