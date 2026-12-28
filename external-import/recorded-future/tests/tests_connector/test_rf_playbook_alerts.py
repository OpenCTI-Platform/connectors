import datetime
from unittest.mock import MagicMock, patch

import pytest
import pytz
import requests
from rflib.pyrf import RecordedFutureApiClient
from rflib.rf_playbook_alerts import RecordedFuturePlaybookAlertConnector

# pycti AppLogger methods: it has no exception()
PYCTI_LOGGER_METHODS = ["debug", "info", "warning", "error"]


def _given_connector(summaries, categories=("domain_abuse",)):
    helper = MagicMock()
    helper.connector_logger = MagicMock(spec=PYCTI_LOGGER_METHODS)
    state = {}
    helper.get_state.side_effect = lambda: state
    helper.set_state.side_effect = state.update
    helper.connect_id = "connector-1"
    helper.connect_name = "RecordedFuture"
    helper.api.work.initiate_work.return_value = "work-1"
    api = MagicMock()
    api.get_playbook_id.side_effect = lambda **_: setattr(
        api, "playbook_alerts_summaries", list(summaries)
    )
    connector = RecordedFuturePlaybookAlertConnector.__new__(
        RecordedFuturePlaybookAlertConnector
    )
    connector.helper = helper
    connector.api_recorded_future = api
    connector.playbook_categories = list(categories)
    connector.playbook_alert_priority_threshold = {c: "High" for c in categories}
    connector.debug_var = False
    connector.create_incident_from_playbook_alert_domain_abuse = MagicMock()
    return connector


def _summary(alert_id, category="domain_abuse"):
    return MagicMock(playbook_alert_id=alert_id, category=category, title=alert_id)


def _full_alert(status="Active"):
    return {"data": {"panel_status": {"status": status}, "playbook_alert_id": "id"}}


def _http_error(status_code):
    return requests.exceptions.HTTPError(response=MagicMock(status_code=status_code))


# Scenario: an alert failing on a temporary API error closes the work in error and keeps the checkpoint (issue #8942)
@pytest.mark.parametrize(
    "temporary_error",
    [requests.exceptions.ConnectionError("down"), _http_error(503), _http_error(429)],
)
def test_failed_playbook_alert_closes_work_in_error_and_keeps_checkpoint(
    temporary_error,
):
    # Given two alerts of one category with a checkpoint, the second one fails on a temporary API error
    connector = _given_connector([_summary("a1"), _summary("a2")])
    checkpoint = "2026-12-01T00:00:00"
    connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"] = checkpoint
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _full_alert()
    )
    connector.create_incident_from_playbook_alert_domain_abuse.side_effect = [
        None,
        temporary_error,
    ]

    # When the playbook alerts run
    connector.run()

    # Then the work is closed in error and the category checkpoint is not advanced
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "1 playbook alert(s) failed, see the connector logs", in_error=True
    )
    state = connector.helper.get_state()
    assert state["last_playbook_alerts_run_domain_abuse"] == checkpoint
    # And the log names the failed alert
    connector.helper.connector_logger.error.assert_called_once_with(
        "[PLAYBOOK ALERTS] Alert failed, it will be retried",
        meta={"alert_id": "a2", "category": "domain_abuse"},
    )


# Scenario: an alert that would fail again is skipped and does not hold the checkpoint
@pytest.mark.parametrize(
    "permanent_error", [KeyError("panel_status"), _http_error(404)]
)
def test_alert_failing_on_a_permanent_error_is_skipped_and_checkpoint_advances(
    permanent_error,
):
    # Given two alerts of one category with a checkpoint, the first one cannot be imported
    connector = _given_connector([_summary("a1"), _summary("a2")])
    checkpoint = "2026-12-01T00:00:00"
    connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"] = checkpoint
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _full_alert()
    )
    connector.create_incident_from_playbook_alert_domain_abuse.side_effect = [
        permanent_error,
        None,
    ]

    # When the playbook alerts run
    connector.run()

    # Then the next alert is still imported and the work is closed as a success
    assert connector.create_incident_from_playbook_alert_domain_abuse.call_count == 2
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "RecordedFuture connector successfully run for Playbook Alerts"
    )
    # And the checkpoint advances past the skipped alert
    state = connector.helper.get_state()
    assert state["last_playbook_alerts_run_domain_abuse"] > checkpoint
    # And the skip is logged as a warning naming the alert
    connector.helper.connector_logger.warning.assert_called_once()
    meta = connector.helper.connector_logger.warning.call_args.kwargs["meta"]
    assert meta["alert_id"] == "a1"
    assert meta["category"] == "domain_abuse"


# Scenario: a failure on the first run keeps the lower bound of the query for the next run
def test_failed_first_run_keeps_the_query_lower_bound_for_the_next_run():
    # Given a category without checkpoint whose only alert fails
    connector = _given_connector([_summary("a1")])
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _full_alert()
    )
    connector.create_incident_from_playbook_alert_domain_abuse.side_effect = (
        requests.exceptions.ConnectionError("down")
    )
    get_playbook_id = connector.api_recorded_future.get_playbook_id

    # When the playbook alerts run twice
    connector.run()
    first_lower_bound = get_playbook_id.call_args.kwargs["trigger_from"]
    connector.run()

    # Then the second run queries from the lower bound of the first one
    assert get_playbook_id.call_args.kwargs["trigger_from"] == first_lower_bound
    assert (
        connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"]
        == first_lower_bound
    )


# Scenario: without failure the work is closed as a success and the checkpoint advances
def test_successful_playbook_alerts_close_work_and_save_checkpoint():
    connector = _given_connector([_summary("a1")])
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _full_alert()
    )

    connector.run()

    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "RecordedFuture connector successfully run for Playbook Alerts"
    )
    connector.helper.set_state.assert_called()


RUN_START = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=pytz.UTC)


def _run_at(connector, run_start=RUN_START):
    with patch("rflib.rf_playbook_alerts.datetime.datetime") as dt:
        dt.now.return_value = run_start
        connector.run()


# Scenario: the checkpoint is the end of the search window, so alerts triggered during the run are fetched next time
def test_checkpoint_is_the_end_of_the_search_window():
    connector = _given_connector([])
    connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"] = "old"

    _run_at(connector)

    kwargs = connector.api_recorded_future.get_playbook_id.call_args.kwargs
    assert kwargs["trigger_from"] == "old"
    assert kwargs["trigger_to"] == "2026-01-02T03:04:05"
    state = connector.helper.get_state()
    assert state["last_playbook_alerts_run_domain_abuse"] == "2026-01-02T03:04:05"


# Scenario: the first run starts 24 hours before the run start, in UTC
def test_first_run_starts_one_day_before_the_run_start_in_utc():
    connector = _given_connector([])

    _run_at(connector)

    kwargs = connector.api_recorded_future.get_playbook_id.call_args.kwargs
    assert kwargs["trigger_from"] == "2026-01-01T03:04:05"


# Scenario: a failed search keeps the checkpoint and closes the work in error
def test_failed_search_keeps_checkpoint_and_closes_work_in_error():
    connector = _given_connector([])
    connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"] = "old"
    connector.api_recorded_future.get_playbook_id.side_effect = _http_error(503)

    _run_at(connector)

    state = connector.helper.get_state()
    assert state["last_playbook_alerts_run_domain_abuse"] == "old"
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1",
        "1 playbook alert search(es) failed, see the connector logs",
        in_error=True,
    )


# Scenario: the work message tells failed searches apart from failed alerts
def test_work_message_counts_failed_searches_and_failed_alerts():
    connector = _given_connector(
        [_summary("a1")], categories=("domain_abuse", "code_repo_leakage")
    )
    api = connector.api_recorded_future

    def search(category, **_):
        if category == "code_repo_leakage":
            raise _http_error(503)
        api.playbook_alerts_summaries = [_summary("a1")]

    api.get_playbook_id.side_effect = search
    api.get_complete_playbook_alert.side_effect = _http_error(503)

    _run_at(connector)

    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1",
        "1 playbook alert search(es) and 1 playbook alert(s) failed, "
        "see the connector logs",
        in_error=True,
    )


def _alert_with_priority(priority):
    return {
        "data": {
            "panel_status": {"status": "Active", "priority": priority},
            "playbook_alert_id": "id",
        }
    }


# Scenario: an alert within the threshold never triggers an OpenCTI lookup
def test_alert_within_threshold_is_not_looked_up():
    connector = _given_connector([])

    assert not connector._is_new_below_threshold(
        _alert_with_priority("High"), "incident--1", "domain_abuse"
    )
    connector.helper.api.incident.read.assert_not_called()


# Scenario: an updated alert below the threshold is imported only if its Incident exists
@pytest.mark.parametrize("existing, skipped", [(None, True), ({"id": "x"}, False)])
def test_alert_below_threshold_is_skipped_only_when_its_incident_is_new(
    existing, skipped
):
    connector = _given_connector([])
    connector.helper.api.incident.read.return_value = existing

    result = connector._is_new_below_threshold(
        _alert_with_priority("Informational"), "incident--1", "domain_abuse"
    )

    assert result is skipped
    connector.helper.api.incident.read.assert_called_once_with(id="incident--1")


# Scenario: a failing Incident lookup is temporary, so the alert is retried
def test_failed_incident_lookup_keeps_checkpoint():
    connector = _given_connector([_summary("a1")])
    connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"] = "old"
    connector.helper.api.incident.read.side_effect = RuntimeError("platform down")
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _alert_with_priority("Informational")
    )
    connector.create_incident_from_playbook_alert_domain_abuse = (
        lambda alert: connector._is_new_below_threshold(alert, "i", "domain_abuse")
    )

    _run_at(connector)

    state = connector.helper.get_state()
    assert state["last_playbook_alerts_run_domain_abuse"] == "old"
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "1 playbook alert(s) failed, see the connector logs", in_error=True
    )


def _given_client():
    client = RecordedFutureApiClient.__new__(RecordedFutureApiClient)
    client.helper = MagicMock()
    client.base_url = "https://api.test/"
    client.x_rf_token = "token"
    client.playbook_alerts_summaries = []
    client.session = MagicMock()
    client._header_response_control = MagicMock()
    client._data_control = MagicMock()
    return client


WINDOW_START = "2026-02-01T00:00:00"
BEFORE_WINDOW = "2026-01-15T00:00:00.000Z"


def _found(alert_id, created, updated=None):
    return {
        "playbook_alert_id": alert_id,
        "priority": "High",
        "created": created,
        "updated": updated or created,
        "category": "domain_abuse",
        "title": alert_id,
    }


def _search_page(alerts, total):
    response = MagicMock()
    response.json.return_value = {
        "counts": {"total": total, "returned": len(alerts)},
        "data": alerts,
    }
    return response


def _in_window(second):
    return f"2026-02-01T00:00:{second:02d}.000Z"


# Scenario: the created pass filters on priority, and the updated pass only keeps alerts created before the window
def test_search_updated_pass_skips_alerts_created_in_the_window():
    client = _given_client()
    client.session.post.side_effect = [
        _search_page([_found("new", _in_window(1))], 1),
        _search_page(
            [
                _found("new", _in_window(1), _in_window(2)),
                _found("new-below-threshold", _in_window(3)),
                _found("old", BEFORE_WINDOW, _in_window(4)),
            ],
            3,
        ),
    ]

    client.get_playbook_id("domain_abuse", WINDOW_START, "end", "High")

    bodies = [c.kwargs["json"] for c in client.session.post.call_args_list]
    assert [b["order_by"] for b in bodies] == ["created", "modified"]
    assert "created_range" in bodies[0] and "priority" in bodies[0]
    assert "updated_range" in bodies[1] and "priority" not in bodies[1]
    ids = [s.playbook_alert_id for s in client.playbook_alerts_summaries]
    assert ids == ["new", "old"]


# Scenario: a search failure is raised, so the caller keeps its checkpoint
def test_search_raises_on_api_error():
    client = _given_client()
    client.session.post.return_value.raise_for_status.side_effect = _http_error(503)

    with pytest.raises(requests.exceptions.HTTPError):
        client.get_playbook_id("domain_abuse", WINDOW_START, "end", "High")


# Scenario: past the 10,000 results cap, the search restarts from the last date seen
@patch("rflib.pyrf.PLAYBOOK_SEARCH_PAGE_SIZE", 2)
@patch("rflib.pyrf.PLAYBOOK_SEARCH_MAX_RESULTS", 4)
def test_search_restarts_from_last_date_at_results_cap():
    client = _given_client()
    alerts = [_found(f"a{n}", _in_window(n)) for n in range(1, 6)]
    client.session.post.side_effect = [
        _search_page(alerts[0:2], 5),
        _search_page(alerts[2:4], 5),
        _search_page(alerts[3:5], 2),
        _search_page([], 0),
    ]

    client.get_playbook_id("domain_abuse", WINDOW_START, "end", "High")

    bodies = [c.kwargs["json"] for c in client.session.post.call_args_list]
    assert [b["from"] for b in bodies] == [0, 2, 0, 0]
    assert [b["created_range"]["from"] for b in bodies[:3]] == [
        WINDOW_START,
        WINDOW_START,
        _in_window(4),
    ]
    ids = [s.playbook_alert_id for s in client.playbook_alerts_summaries]
    assert ids == ["a1", "a2", "a3", "a4", "a5"]


# Scenario: a cap reached on a single date cannot be split, so the search fails
@patch("rflib.pyrf.PLAYBOOK_SEARCH_PAGE_SIZE", 2)
@patch("rflib.pyrf.PLAYBOOK_SEARCH_MAX_RESULTS", 4)
def test_search_raises_when_cap_reached_on_one_date():
    client = _given_client()
    same = _in_window(0)
    client.session.post.side_effect = [
        _search_page([_found("a1", same), _found("a2", same)], 9),
        _search_page([_found("a3", same), _found("a4", same)], 9),
    ]

    with pytest.raises(ValueError):
        client.get_playbook_id("domain_abuse", same, "end", "High")
