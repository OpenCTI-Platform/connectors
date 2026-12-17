import json
from unittest.mock import MagicMock, patch

from rflib.rf_playbook_alerts import RecordedFuturePlaybookAlertConnector

_PANEL_STATUS = {
    "case_rule_label": "Test category",
    "entity_name": "subject",
    "priority": "High",
    "created": "2025-01-01T00:00:00.000Z",
    "updated": "2025-01-02T00:00:00.000Z",
}


def _build_connector():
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


def test_identity_novel_exposures_never_models_the_exposed_secret():
    """The exposed secret and free text of the evidence never become observables."""
    # Given an identity exposure whose secret and compromised host hold values
    connector = _build_connector()

    # When the alert is converted
    _identity_novel_exposures(connector)

    # Then no URL nor File comes from the evidence
    objects = _bundled_objects(connector)
    assert not [o for o in objects if o["type"] in ("url", "file")]
    # And the IP of the infrastructure is still there, once
    assert len([o for o in objects if o["type"] == "ipv4-addr"]) == 1


def _code_repo_leakage(connector, repository_name, evidence):
    connector.create_incident_from_playbook_alert_code_repo_leakage(
        {
            "data": {
                "playbook_alert_id": "plb-2",
                "panel_status": _PANEL_STATUS,
                "panel_evidence_summary": {
                    "repository": {
                        "id": "r1",
                        "name": repository_name,
                        "owner": {"name": "acme"},
                    },
                    "evidence": evidence,
                },
            }
        }
    )


def test_code_repo_leakage_owner_is_a_github_account():
    """The repository owner is a User-Account, not an Identity (issue #6812)."""
    # Given a code repository leakage alert
    connector = _build_connector()

    # When the alert is converted
    _code_repo_leakage(connector, "repo", [])

    # Then the owner is a GitHub account related to the incident
    objects = _bundled_objects(connector)
    accounts = [o for o in objects if o["type"] == "user-account"]
    assert [(a["account_login"], a["account_type"]) for a in accounts] == [
        ("acme", "github")
    ]
    assert not [o for o in objects if o["type"] == "identity" and o["name"] == "acme"]
    # And a repository name that is not a URL is not an observable
    assert not [o for o in objects if o["type"] == "url"]


def test_code_repo_leakage_models_repository_and_commit_urls_not_content():
    """Repository and commit URLs become observables, the leaked content is not parsed (issue #6812)."""
    # Given a leak whose content holds a URL with a key
    connector = _build_connector()
    repository = "https://github.com/acme/app"
    commit = repository + "/commit/abc"
    evidence = [
        {
            "url": commit,
            "content": "requests.get('https://api.example.com/v1?api_key=SECRET')",
            "targets": [{"name": "example.com"}],
        }
    ]

    # When the alert is converted
    _code_repo_leakage(connector, repository, evidence)

    # Then only the repository and commit URLs are observables, linked to the incident
    objects = _bundled_objects(connector)
    urls = [o for o in objects if o["type"] == "url"]
    assert sorted(o["value"] for o in urls) == [repository, commit]
    assert not [o for o in objects if o["type"] == "domain-name"]
    related = {o["source_ref"] for o in objects if o["type"] == "relationship"}
    assert {o["id"] for o in urls} <= related


def test_code_repo_leakage_url_is_added_once():
    """A URL given both as repository and as evidence is one observable, one relationship."""
    connector = _build_connector()
    repository = "https://github.com/acme/app"

    _code_repo_leakage(connector, repository, [{"url": repository}])

    objects = _bundled_objects(connector)
    urls = [o for o in objects if o["type"] == "url"]
    assert len(urls) == 1
    relationships = [
        o
        for o in objects
        if o["type"] == "relationship" and o["source_ref"] == urls[0]["id"]
    ]
    assert len(relationships) == 1
