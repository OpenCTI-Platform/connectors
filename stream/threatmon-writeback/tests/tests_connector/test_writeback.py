"""The stream callback, end to end against the mock ThreatMon status API."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

from conftest import (
    ALARM_CODE,
    IMPORT_USER_ID,
    OCTI_EXT,
    incident,
    make_connector,
    message,
    retry,
    status_patch,
)


def sent(mock):
    return [r["body"] for r in mock.requests]


def test_closing_an_incident_resolves_the_alarm(mock_status):
    connector = make_connector(mock_status)
    connector.process_message(message())
    assert mock_status.alarms[ALARM_CODE] == "Resolved"
    body = sent(mock_status)[0]
    assert body["alarmIds"] == [ALARM_CODE]
    assert body["status"] == "Resolved"
    assert "workflow status CLOSED" in body["remarks"]
    assert "Phishing Domain Detected" in body["remarks"]
    assert connector.helper.connector_logger.levels("info") == [
        "ThreatMon alarm status updated"
    ]


def test_request_carries_key_and_user_agent(mock_status):
    make_connector(mock_status).process_message(message())
    headers = mock_status.requests[0]["headers"]
    assert headers["X-COMPANY-API-KEY"] == "test-external-key"
    assert headers["User-Agent"].startswith("threatmon-opencti-writeback/")
    assert mock_status.requests[0]["query"] == {}


def test_case_incident_is_written_back_too(mock_status):
    case = incident(type="case-incident")
    make_connector(mock_status).process_message(
        message(case, patch=status_patch("IN_PROGRESS"))
    )
    assert mock_status.alarms[ALARM_CODE] == "In Progress"
    assert sent(mock_status)[0]["remarks"].startswith(
        "Set to In Progress in OpenCTI: Case"
    )


def test_default_mapping(mock_status):
    expected = {
        "NEW": "Open",
        "In progress": "In Progress",
        "CLOSED": "Resolved",
        "DECLINED": "Ignore",
        "False Positive": "False Positive",
    }
    connector = make_connector(mock_status)
    for name, status in expected.items():
        connector.process_message(message(patch=status_patch(name)))
        assert sent(mock_status)[-1]["status"] == status, name


def test_unmapped_workflow_status_is_not_sent(mock_status):
    connector = make_connector(mock_status)
    connector.process_message(message(patch=status_patch("TO_BE_QUALIFIED")))
    assert mock_status.requests == []
    assert connector.helper.connector_logger.levels("info") == [
        "Workflow status is not mapped to a ThreatMon status, not written back"
    ]


def test_custom_mapping(mock_status):
    connector = make_connector(
        mock_status, status_mapping="ANALYZED:Resolved,PENDING:In Progress"
    )
    connector.process_message(message(patch=status_patch("ANALYZED")))
    connector.process_message(message(patch=status_patch("CLOSED")))
    assert [b["status"] for b in sent(mock_status)] == ["Resolved"]


def test_change_by_the_import_user_is_never_echoed(mock_status):
    make_connector(mock_status).process_message(message(user_id=IMPORT_USER_ID))
    applicant = json.loads(message().data)
    applicant["origin"]["applicant_id"] = IMPORT_USER_ID
    make_connector(mock_status).process_message(
        SimpleNamespace(event="update", data=json.dumps(applicant))
    )
    assert mock_status.requests == []


def test_entity_not_created_by_the_import_is_ignored(mock_status):
    # An analyst can add a ThreatMon external reference to any Incident; only
    # the platform-set creator proves it came from the import connector.
    forged = incident()
    forged["extensions"][OCTI_EXT]["creator_ids"] = ["someone-else"]
    no_ext = incident()
    del no_ext["extensions"]
    connector = make_connector(mock_status)
    connector.process_message(message(forged))
    connector.process_message(message(no_ext))
    assert mock_status.requests == []


def test_no_alarm_code_is_ignored(mock_status):
    connector = make_connector(mock_status)
    connector.process_message(message(incident(external_references=[])))
    connector.process_message(
        message(
            incident(
                external_references=[{"source_name": "ThreatMon", "external_id": "x"}]
            )
        )
    )
    connector.process_message(
        message(
            incident(
                external_references=[{"source_name": "Other", "external_id": "123"}]
            )
        )
    )
    assert mock_status.requests == []


def test_other_changes_and_events_are_ignored(mock_status):
    connector = make_connector(mock_status)
    description = [{"op": "replace", "path": "/description", "value": "edited"}]
    connector.process_message(message(patch=description))
    connector.process_message(message(event="create"))
    connector.process_message(message(event="delete"))
    connector.process_message(message(incident(type="report")))
    removed = [{"op": "remove", "path": f"/extensions/{OCTI_EXT}/workflow_status_name"}]
    connector.process_message(message(patch=removed))
    connector.process_message(SimpleNamespace(event="update", data="not json"))
    connector.process_message(SimpleNamespace(event="update", data="[]"))
    assert mock_status.requests == []
    assert connector.helper.connector_logger.levels("error") == []


def test_workflow_id_only_patch_uses_the_entity_status_name(mock_status):
    patch = [
        {"op": "replace", "path": f"/extensions/{OCTI_EXT}/workflow_id", "value": "x"}
    ]
    make_connector(mock_status).process_message(message(patch=patch))
    assert sent(mock_status)[0]["status"] == "Resolved"


def test_patch_value_wins_over_the_entity(mock_status):
    # The entity may already show a later status; this event's change is sent.
    make_connector(mock_status).process_message(message(patch=status_patch("NEW")))
    assert sent(mock_status)[0]["status"] == "Open"


def test_same_status_is_skipped_quietly(mock_status):
    mock_status.alarms[ALARM_CODE] = "Resolved"
    connector = make_connector(mock_status)
    connector.process_message(message())
    assert mock_status.history == []
    assert connector.helper.connector_logger.levels("info") == [
        "ThreatMon alarm already had this status"
    ]


def test_unknown_alarm_is_a_warning_not_a_crash(mock_status):
    connector = make_connector(mock_status)
    connector.process_message(message(incident(code=999999999)))
    assert connector.helper.connector_logger.levels("warning")
    assert connector.helper.connector_logger.levels("error") == []
    assert len(mock_status.requests) == 1  # a 404 is an answer, not retried


def test_wrong_key_is_reported_and_retried_later(mock_status):
    mock_status.api_key = "renewed"
    connector = make_connector(mock_status)
    connector.process_message(message())
    assert len(mock_status.requests) == 2  # a single transient 403 is retried
    (warning,) = [
        r
        for r in connector.helper.connector_logger.records
        if r[0] == "warning" and "retrying" in r[1]
    ]
    assert "whitelisted" in warning[2]["error"]
    (reported,) = connector.helper.connector_info.errors
    assert reported["code"] == "api.authorization"
    assert "23359573" in reported["message"]
    logs = json.dumps(connector.helper.connector_logger.records)
    assert "test-external-key" not in logs + json.dumps(
        connector.helper.connector_info.errors
    )
    # The key is fixed on the ThreatMon side: the pending change goes through.
    mock_status.api_key = "test-external-key"
    retry(connector, 10)
    assert mock_status.alarms[ALARM_CODE] == "Resolved"


def test_transient_403_is_retried(mock_status):
    mock_status.fail_next = [403]
    make_connector(mock_status).process_message(message())
    assert mock_status.alarms[ALARM_CODE] == "Resolved"


def test_outage_is_retried_later_with_growing_delays(mock_status):
    mock_status.fail_next = [503, 429]
    mock_status.drop_next = 1
    connector = make_connector(mock_status)
    connector.process_message(message())  # dropped connection
    assert [j.status for j in connector.queue.pending()] == ["Resolved"]
    retry(connector, 9)
    assert len(mock_status.requests) == 1  # not due yet
    retry(connector, 1)  # +10 s: 503
    retry(connector, 19)
    assert len(mock_status.requests) == 2
    retry(connector, 1)  # +20 s: 429
    retry(connector, 40)  # +40 s: accepted
    assert len(mock_status.requests) == 4
    assert mock_status.alarms[ALARM_CODE] == "Resolved"
    assert connector.queue.pending() == []


def test_lasting_outage_gives_up_after_an_hour_and_reports_it(mock_status):
    mock_status.fail_next = [503] * 100
    connector = make_connector(mock_status)
    connector.process_message(message())
    for _ in range(60):
        retry(connector, 300)
    assert connector.queue.pending() == []
    assert 10 <= len(mock_status.requests) <= 20  # 10, 20, 40 … 300 s apart
    errors = connector.helper.connector_logger.levels("error")
    assert len(errors) == 1 and "given up" in errors[0]
    assert connector.helper.connector_info.errors[-1]["code"] == "api.server"


def test_newer_change_replaces_a_pending_one(mock_status):
    mock_status.fail_next = [503]
    connector = make_connector(mock_status)
    connector.process_message(message(patch=status_patch("CLOSED")))
    connector.process_message(message(patch=status_patch("IN_PROGRESS")))
    assert [j.status for j in connector.queue.pending()] == []
    assert mock_status.alarms[ALARM_CODE] == "In Progress"
    retry(connector, 600)
    assert [r["body"]["status"] for r in mock_status.requests] == [
        "Resolved",
        "In Progress",
    ]


def test_unmapped_status_cancels_a_pending_change(mock_status):
    mock_status.fail_next = [503]
    connector = make_connector(mock_status)
    connector.process_message(message(patch=status_patch("CLOSED")))
    connector.process_message(message(patch=status_patch("TO_BE_QUALIFIED")))
    retry(connector, 600)
    assert len(mock_status.requests) == 1
    assert mock_status.alarms[ALARM_CODE] == "Open"


def test_refused_change_is_not_retried(mock_status):
    connector = make_connector(mock_status, status_mapping="CLOSED:Resolved")
    connector.client.set_status(ALARM_CODE, "Open", "r")  # works
    mock_status.requests.clear()
    connector.queue.submit(
        __import__("connector.writeback_queue", fromlist=["StatusJob"]).StatusJob(
            code=ALARM_CODE, status="Waiting For Approval", remarks="r"
        )
    )
    retry(connector, 600)
    assert len(mock_status.requests) == 1
    assert connector.helper.connector_info.errors[-1]["code"] == "api.unknown"


def test_unexpected_error_never_escapes_or_loops(mock_status):
    connector = make_connector(mock_status)
    calls = []

    def boom(*_args):
        calls.append(1)
        raise RuntimeError("bug")

    connector.client.set_status = boom
    connector.process_message(message())
    retry(connector, 600)
    assert calls == [1]
    assert connector.queue.pending() == []
    assert connector.helper.connector_logger.levels("error") == [
        "ThreatMon write-back failed, change dropped"
    ]


def test_callback_returns_at_once_when_threatmon_hangs(mock_status):
    # pycti stops a stream connector whose callback blocks for 45 s: the
    # callback only queues, the worker thread waits for ThreatMon.
    mock_status.delay = 2.0
    connector = make_connector(mock_status)
    connector.queue._clock = time.monotonic
    connector.queue.start()
    try:
        started = time.monotonic()
        connector.process_message(message())
        assert time.monotonic() - started < 0.5
        deadline = time.monotonic() + 10
        while mock_status.alarms[ALARM_CODE] != "Resolved":
            assert time.monotonic() < deadline, "the worker did not send the change"
            time.sleep(0.1)
    finally:
        connector.queue.stop()


def test_customer_name_is_sent_for_mssp(mock_status):
    make_connector(mock_status, customer_name="Sub Company").process_message(message())
    assert mock_status.requests[0]["query"] == {"customerName": "Sub Company"}
    assert mock_status.alarms[ALARM_CODE] == "Resolved"


def test_check_stream_id(mock_status):
    connector = make_connector(mock_status)
    connector.check_stream_id()
    connector.helper.connect_live_stream_id = "ChangeMe"
    try:
        connector.check_stream_id()
    except ValueError as err:
        assert "CONNECTOR_LIVE_STREAM_ID" in str(err)
    else:
        raise AssertionError("expected a ValueError")


def test_first_start_reads_the_stream_from_now(mock_status, monkeypatch):
    # Lab finding: without a position pycti starts at 0-0 and replays changes
    # analysts made before the connector was deployed.
    connector = make_connector(mock_status)
    calls = {}
    connector.helper.listen_stream = lambda **kwargs: calls.update(kwargs)
    monkeypatch.setattr("connector.connector.time.time", lambda: 1766428800.123)
    connector.run()  # pycti's listen_stream returns at once
    assert calls["start_timestamp"] == "1766428800123"
    # The worker keeps running after run() returned (lab finding).
    connector.queue._clock = time.monotonic
    connector.process_message(message())
    deadline = time.monotonic() + 5
    while mock_status.alarms[ALARM_CODE] != "Resolved":
        assert time.monotonic() < deadline, "the worker is not running"
        time.sleep(0.05)
    connector.queue.stop()
    assert calls["message_callback"] == connector.process_message


def test_restart_keeps_the_saved_position(mock_status):
    connector = make_connector(mock_status)
    connector.helper.get_state = lambda: {"start_from": "1766428800123-0"}
    assert connector.first_start_timestamp() is None


def test_configured_start_timestamp_wins(mock_status):
    connector = make_connector(mock_status)
    connector.helper.connect_live_stream_start_timestamp = 1766000000000
    assert connector.first_start_timestamp() is None


def test_change_arriving_during_a_call_is_kept(mock_status):
    # The worker sends CLOSED; while ThreatMon answers, the analyst moves the
    # Incident on. The newer change must stay queued, whatever the answer.
    for outcome in ("ok", "fail"):
        mock_status.alarms[ALARM_CODE] = "Open"
        connector = make_connector(mock_status)
        real = connector.client.set_status

        def racing(code, status, remarks, outcome=outcome, real=real, c=connector):
            c.client.set_status = real
            c.queue._thread = object()  # queue only: the worker is "busy"
            c.process_message(message(patch=status_patch("IN_PROGRESS")))
            c.queue._thread = None
            if outcome == "fail":
                from threatmon_client import ThreatMonConnectionError

                raise ThreatMonConnectionError("timeout")
            return real(code, status, remarks)

        connector.client.set_status = racing
        connector.process_message(message(patch=status_patch("CLOSED")))
        connector.queue.run_due()
        assert mock_status.alarms[ALARM_CODE] == "In Progress", outcome
        assert connector.queue.pending() == []


def test_reference_edited_to_another_alarm_is_not_written_back(mock_status):
    # Any user with write access can edit the external reference: the code is
    # only trusted when the import's STIX ID derived from it is on the entity.
    moved = incident(code=ALARM_CODE)
    moved["external_references"][0]["external_id"] = "23359999"
    connector = make_connector(mock_status)
    connector.process_message(message(moved))
    assert mock_status.requests == []
    assert connector.helper.connector_logger.levels("warning")


def test_binding_uses_the_entity_id_or_the_stored_stix_ids(mock_status):
    from connector.mapping import alarm_stix_id

    connector = make_connector(mock_status)
    no_ids = incident(stix_ids=[])
    connector.process_message(message(no_ids))
    assert mock_status.requests == []
    by_id = incident(stix_ids=[], id=alarm_stix_id("incident", ALARM_CODE))
    connector.process_message(message(by_id))
    assert mock_status.alarms[ALARM_CODE] == "Resolved"


def test_known_ids_from_the_lab_match():
    # IDs seen in the lab (OpenCTI 7) on entities made by the import.
    from connector.mapping import alarm_stix_id

    assert (
        alarm_stix_id("incident", 23359564)
        == "incident--36001a29-fe1b-5fb4-95fc-7934f59efd23"
    )
    assert (
        alarm_stix_id("case-incident", 23359566)
        == "case-incident--5331fb53-cfa7-55f6-b4c0-0cdd0b903dbb"
    )


def test_case_incident_needs_the_case_id(mock_status):
    from connector.mapping import alarm_stix_id

    wrong = incident(
        type="case-incident", stix_ids=[alarm_stix_id("incident", ALARM_CODE)]
    )
    connector = make_connector(mock_status)
    connector.process_message(message(wrong))
    assert mock_status.requests == []


def test_scope_limits_the_entity_types(mock_status):
    connector = make_connector(mock_status)
    connector.entity_types = {"incident"}  # CONNECTOR_SCOPE=Incident
    connector.process_message(message(incident(type="case-incident")))
    assert mock_status.requests == []
    connector.process_message(message())
    assert mock_status.alarms[ALARM_CODE] == "Resolved"


def test_connector_scope_setting_is_applied(mock_status):
    from conftest import settings_dict
    from connector import ConnectorSettings, ThreatMonWritebackConnector

    assert make_connector(mock_status).entity_types == {"incident", "case-incident"}
    data = settings_dict(api_url=mock_status.url)
    data["connector"]["scope"] = "Incident"

    class StubSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            return handler(data)

    helper = make_connector(mock_status).helper
    connector = ThreatMonWritebackConnector(config=StubSettings(), helper=helper)
    assert connector.entity_types == {"incident"}
