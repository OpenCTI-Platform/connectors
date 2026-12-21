from unittest.mock import MagicMock

import pytest
import requests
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
