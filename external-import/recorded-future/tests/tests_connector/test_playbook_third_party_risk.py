import json
from unittest.mock import MagicMock, patch

import pytest
import stix2
from rflib.pyrf import RecordedFutureApiClient
from rflib.rf_playbook_alerts import RecordedFuturePlaybookAlertConnector

GOOGLE_ALERT_ID = "task:43d671bd-2640-455a-ac4c-58a8128c9d4f"


def _alert(priority="High", status="New", assessments=None, log=None, targets=None):
    """Shape of POST /playbook-alert/third_party_risk/{id}, recorded on 2026-12-14."""
    return {
        "data": {
            "playbook_alert_id": GOOGLE_ALERT_ID,
            "panel_status": {
                "status": status,
                "priority": priority,
                "created": "2026-02-26T15:49:48.302Z",
                "updated": "2026-02-26T15:49:48.378Z",
                "entity_id": "B_HE4",
                "entity_name": "Google",
                "entity_criticality": "High",
                "risk_score": "89",
                "targets": (
                    [{"name": "Recent Reported Cyber Attack"}]
                    if targets is None
                    else targets
                ),
            },
            "panel_evidence_summary": {
                "assessments": (
                    [
                        {
                            "risk_rule": "Recent Reported Cyber Attack",
                            "level": 3,
                            "added": "2026-02-26T15:34:37.575Z",
                            "evidence": {
                                "type": "summary_string",
                                "summary": "Attack on <e id=B_HE4>Google</e>\nsee | link",
                                "data": [],
                            },
                        }
                    ]
                    if assessments is None
                    else assessments
                )
            },
            "panel_log_v2": (
                [
                    {
                        "id": "uuid:1",
                        "created": "2026-02-26T15:49:48.302Z",
                        "changes": [
                            {
                                "type": "assessment_change",
                                "risk_attribute": "Recent Reported Cyber Attack",
                                "added": {
                                    "level": 3,
                                    "evidence_string": "Reported attack",
                                },
                            }
                        ],
                    },
                    {
                        "id": "uuid:2",
                        "created": "2026-02-27T00:00:00.000Z",
                        "changes": [
                            {
                                "type": "priority_change",
                                "old": "High",
                                "new": "Moderate",
                            },
                            {
                                "type": "assessment_change",
                                "risk_attribute": "Cyber Exploit Signal: Critical",
                                "removed": {
                                    "level": 2,
                                    "evidence_string": "Large increase of references:\n4953 References",
                                },
                            },
                        ],
                    },
                ]
                if log is None
                else log
            ),
        }
    }


def _connector(existing_incident=None, threshold="Informational"):
    connector = RecordedFuturePlaybookAlertConnector.__new__(
        RecordedFuturePlaybookAlertConnector
    )
    connector.helper = MagicMock()
    connector.helper.api.incident.read.return_value = existing_incident
    connector.work_id = "work"
    connector.author = RecordedFuturePlaybookAlertConnector._create_author()
    connector.tlp = stix2.TLP_AMBER
    connector.severity_links = {
        "High": "high",
        "Moderate": "medium",
        "Informational": "low",
    }
    connector.playbook_alert_priority_threshold = {"third_party_risk": threshold}
    return connector


def _sent_objects(connector):
    bundle = connector.helper.send_stix2_bundle.call_args.args[0]
    return json.loads(bundle)["objects"]


def _of_type(objects, stix_type):
    return [o for o in objects if o["type"] == stix_type]


# Scenario: an alert becomes one Incident targeting the supplier Organization
def test_alert_becomes_incident_targeting_the_supplier():
    connector = _connector()

    connector.create_incident_from_playbook_alert_third_party_risk(_alert())

    objects = _sent_objects(connector)
    (incident,) = _of_type(objects, "incident")
    organization = next(
        o for o in _of_type(objects, "identity") if o["name"] == "Google"
    )
    (relationship,) = _of_type(objects, "relationship")
    assert incident["name"] == "[Third-Party Risk] Google"
    assert incident["severity"] == "high"
    assert incident["incident_type"] == "third-party-risk"
    assert incident["labels"] == ["Third-Party Risk"]
    assert incident["created"] == "2026-02-26T15:49:48.302Z"
    assert incident["modified"] == "2026-02-26T15:49:48.378Z"
    assert (relationship["relationship_type"], relationship["source_ref"]) == (
        "targets",
        incident["id"],
    )
    assert relationship["target_ref"] == organization["id"]
    assert organization["external_references"][0]["external_id"] == "B_HE4"
    assert connector.helper.send_stix2_bundle.call_args.kwargs["update"] is True


# Scenario: the description shows the current evidence on one line per rule
def test_description_lists_current_evidence():
    connector = _connector()

    connector.create_incident_from_playbook_alert_third_party_risk(_alert())

    (incident,) = _of_type(_sent_objects(connector), "incident")
    description = incident["description"]
    assert "| Company risk score | 89 |" in description
    assert "| Risk rules triggered | Recent Reported Cyber Attack |" in description
    assert "| Recent Reported Cyber Attack | 3 |" in description
    # the newline and the pipe of the evidence text cannot break the table
    assert "see / link" in description


# Scenario: a downgraded alert without evidence is low severity, with "None" rules
def test_downgraded_alert_without_evidence():
    connector = _connector()
    alert = _alert(priority="Informational", assessments=[], targets=[], log=[])

    connector.create_incident_from_playbook_alert_third_party_risk(alert)

    objects = _sent_objects(connector)
    (incident,) = _of_type(objects, "incident")
    assert incident["severity"] == "low"
    assert "| Risk rules triggered | None |" in incident["description"]
    assert "Current evidence" not in incident["description"]
    assert _of_type(objects, "note") == []


# Scenario: one Note per log entry, with the history of the evidence and priority
def test_notes_follow_the_log():
    connector = _connector()

    connector.create_incident_from_playbook_alert_third_party_risk(_alert())

    objects = _sent_objects(connector)
    (incident,) = _of_type(objects, "incident")
    notes = _of_type(objects, "note")
    assert len(notes) == 2
    assert all(n["object_refs"] == [incident["id"]] for n in notes)
    assert (
        "Evidence added: Recent Reported Cyber Attack (level 3)" in notes[0]["content"]
    )
    assert "Priority changed from High to Moderate" in notes[1]["content"]
    # a multi-line evidence text stays inside its bullet
    assert (
        "- Evidence removed: Cyber Exploit Signal: Critical (level 2) "
        "Large increase of references: 4953 References"
    ) in notes[1]["content"]


# Scenario: a re-import produces the same ids, so nothing is duplicated
def test_ids_are_deterministic():
    first, second = _connector(), _connector()

    first.create_incident_from_playbook_alert_third_party_risk(_alert())
    second.create_incident_from_playbook_alert_third_party_risk(_alert())

    ids = lambda c: sorted(o["id"] for o in _sent_objects(c))  # noqa: E731
    assert ids(first) == ids(second)


# Scenario: a dismissed alert updates its Incident only if it was imported before
@pytest.mark.parametrize("existing, sent", [(None, False), ({"id": "x"}, True)])
def test_dismissed_alert_updates_only_a_known_incident(existing, sent):
    connector = _connector(existing_incident=existing)

    connector.create_incident_from_playbook_alert_third_party_risk(
        _alert(status="Dismissed")
    )

    assert connector.helper.send_stix2_bundle.called is sent
    if sent:
        (incident,) = _of_type(_sent_objects(connector), "incident")
        assert "| Status | Dismissed |" in incident["description"]


# Scenario: a new alert below the threshold is skipped, a known one is updated
@pytest.mark.parametrize("existing, sent", [(None, False), ({"id": "x"}, True)])
def test_alert_below_threshold(existing, sent):
    connector = _connector(existing_incident=existing, threshold="High")

    connector.create_incident_from_playbook_alert_third_party_risk(
        _alert(priority="Informational")
    )

    assert connector.helper.send_stix2_bundle.called is sent


# Scenario: run() lets a dismissed Third-Party alert reach the converter
def test_run_sends_dismissed_third_party_alert_to_the_converter():
    connector = _connector()
    connector.playbook_categories = ["third_party_risk"]
    connector.debug_var = False
    connector.helper.get_state.return_value = {
        "last_playbook_alerts_run_third_party_risk": "2026-01-01T00:00:00"
    }
    api = MagicMock()
    summary = MagicMock(
        title="Google", playbook_alert_id=GOOGLE_ALERT_ID, category="third_party_risk"
    )
    api.get_playbook_id.side_effect = lambda **_: setattr(
        api, "playbook_alerts_summaries", [summary]
    )
    api.get_complete_playbook_alert.return_value = _alert(status="Dismissed")
    connector.api_recorded_future = api

    with patch.object(
        RecordedFuturePlaybookAlertConnector,
        "create_incident_from_playbook_alert_third_party_risk",
    ) as convert:
        connector.run()

    convert.assert_called_once()


# Scenario: the detail of a Third-Party alert asks only the panels it has
@patch("rflib.pyrf.requests.post")
def test_detail_request_uses_third_party_panels(post):
    client = RecordedFutureApiClient.__new__(RecordedFutureApiClient)
    client.helper = MagicMock()
    client.base_url = "https://api.test/"
    client.x_rf_token = "token"
    client._header_response_control = MagicMock()
    client._data_control = MagicMock()
    summary = MagicMock(playbook_alert_id=GOOGLE_ALERT_ID, category="third_party_risk")

    client.get_complete_playbook_alert(summary)

    assert post.call_args.args[0] == (
        "https://api.test/playbook-alert/third_party_risk/" + GOOGLE_ALERT_ID
    )
    assert post.call_args.kwargs["json"] == {"panels": ["status", "summary", "log"]}
