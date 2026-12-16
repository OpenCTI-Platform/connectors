import json
from unittest.mock import MagicMock, patch

import pytest
from rflib.rf_playbook_alerts import RecordedFuturePlaybookAlertConnector

_PANEL_STATUS = {
    "case_rule_label": "Test category",
    "entity_name": "subject",
    "priority": "High",
    "created": "2025-01-01T00:00:00.000Z",
    "updated": "2025-01-02T00:00:00.000Z",
}


def _build_connector(extract_iocs_from_text):
    with patch.object(
        RecordedFuturePlaybookAlertConnector, "__init__", lambda self, *a, **kw: None
    ):
        connector = RecordedFuturePlaybookAlertConnector.__new__(
            RecordedFuturePlaybookAlertConnector
        )
    connector.helper = MagicMock()
    connector.work_id = "work-1"
    connector.tlp = None
    connector.author = RecordedFuturePlaybookAlertConnector._create_author()
    connector.severity_links = {"High": "high"}
    connector.extract_iocs_from_text = extract_iocs_from_text
    return connector


def _bundled_objects(connector):
    bundle = json.loads(connector.helper.send_stix2_bundle.call_args.args[0])
    return bundle["objects"]


def _identity_novel_exposures(connector):
    connector.create_incident_from_playbook_alert_identity_novel_exposures(
        {
            "data": {
                "playbook_alert_id": "plb-1",
                "panel_status": _PANEL_STATUS,
                "panel_evidence_summary": {
                    "subject": "user@example.com",
                    "exposed_secret": {
                        "hashes": [{"algorithm": "MD5", "hash": "b" * 32}],
                        "details": {"clear_text_hint": "see https://leak.example.net"},
                    },
                    "compromised_host": {"url": "https://login.victim-site.org/a"},
                    "infrastructure": {"ip": "8.8.4.4"},
                    "dump": {"name": "dump", "description": "stealer logs"},
                },
            }
        }
    )


@pytest.mark.parametrize(
    "extract_iocs_from_text, expected_urls", [(True, 1), (False, 0)]
)
def test_identity_novel_exposures_url_in_evidence(
    extract_iocs_from_text, expected_urls
):
    """URLs of the evidence become observables when enabled, never the exposed secret (issue #6812)."""
    # Given an identity exposure whose evidence holds a URL, and a URL in the secret
    connector = _build_connector(extract_iocs_from_text)

    # When the alert is converted
    _identity_novel_exposures(connector)

    # Then the evidence URL is an observable only when enabled, the secret never
    objects = _bundled_objects(connector)
    urls = [o["value"] for o in objects if o["type"] == "url"]
    assert len(urls) == expected_urls
    assert "https://leak.example.net" not in urls
    assert not [o for o in objects if o["type"] == "file"]
    # And the IP of the infrastructure is still there, once
    assert len([o for o in objects if o["type"] == "ipv4-addr"]) == 1


def test_code_repo_leakage_owner_is_a_github_account():
    """The repository owner is a User-Account, not an Identity (issue #6812)."""
    # Given a code repository leakage alert
    connector = _build_connector(False)

    # When the alert is converted
    connector.create_incident_from_playbook_alert_code_repo_leakage(
        {
            "data": {
                "playbook_alert_id": "plb-2",
                "panel_status": _PANEL_STATUS,
                "panel_evidence_summary": {
                    "repository": {
                        "id": "r1",
                        "name": "repo",
                        "owner": {"name": "acme"},
                    },
                    "evidence": [],
                },
            }
        }
    )

    # Then the owner is a GitHub account related to the incident
    objects = _bundled_objects(connector)
    accounts = [o for o in objects if o["type"] == "user-account"]
    assert [(a["account_login"], a["account_type"]) for a in accounts] == [
        ("acme", "github")
    ]
    assert not [o for o in objects if o["type"] == "identity" and o["name"] == "acme"]
