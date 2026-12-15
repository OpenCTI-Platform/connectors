from unittest.mock import MagicMock

from rflib.rf_playbook_alerts import RecordedFuturePlaybookAlertConnector


def _given_connector(summaries, categories=("domain_abuse",)):
    helper = MagicMock()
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


# Scenario: a failing alert closes the work in error and keeps the checkpoint (issue #8942)
def test_failed_playbook_alert_closes_work_in_error_and_keeps_checkpoint():
    # Given two alerts of one category with a checkpoint, the second one fails to be converted
    connector = _given_connector([_summary("a1"), _summary("a2")])
    checkpoint = "2026-12-01T00:00:00"
    connector.helper.get_state()["last_playbook_alerts_run_domain_abuse"] = checkpoint
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _full_alert()
    )
    connector.create_incident_from_playbook_alert_domain_abuse.side_effect = [
        None,
        KeyError("boom"),
    ]

    # When the playbook alerts run
    connector.run()

    # Then the work is closed in error and the category checkpoint is not advanced
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "1 playbook alert(s) failed, see the connector logs", in_error=True
    )
    state = connector.helper.get_state()
    assert state["last_playbook_alerts_run_domain_abuse"] == checkpoint


# Scenario: a failure on the first run keeps the lower bound of the query for the next run
def test_failed_first_run_keeps_the_query_lower_bound_for_the_next_run():
    # Given a category without checkpoint whose only alert fails
    connector = _given_connector([_summary("a1")])
    connector.api_recorded_future.get_complete_playbook_alert.return_value = (
        _full_alert()
    )
    connector.create_incident_from_playbook_alert_domain_abuse.side_effect = KeyError(
        "boom"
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
