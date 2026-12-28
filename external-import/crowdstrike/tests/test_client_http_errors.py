"""HTTP errors returned by the CrowdStrike API are raised, not read as empty data."""

import copy
from unittest.mock import MagicMock

import pytest
from crowdstrike_feeds_connector.actor import importer as actor_importer_module
from crowdstrike_feeds_connector.actor.importer import ActorImporter
from crowdstrike_feeds_services.client.actors import ActorsAPI
from crowdstrike_feeds_services.client.reports import ReportsAPI
from crowdstrike_feeds_services.client.vulnerabilities import VulnerabilitiesAPI
from crowdstrike_feeds_services.utils import CrowdStrikeAPIError

SERVER_ERROR = {
    "status_code": 500,
    "body": {
        "errors": [{"code": 500, "message": "Server error"}],
        "resources": [],
    },
}


class _FailingIntel:
    """Stands in for falconpy ``Intel``: every call returns a 500 envelope."""

    def __getattr__(self, name):
        return lambda *args, **kwargs: copy.deepcopy(SERVER_ERROR)


class _ForbiddenIntel:
    """Stands in for falconpy ``Intel``: every call returns a 403 envelope."""

    def __getattr__(self, name):
        return lambda *args, **kwargs: {
            "status_code": 403,
            "body": {"errors": [{"code": 403, "message": "Forbidden"}]},
        }


def _api(api_cls, intel=None):
    api = api_cls.__new__(api_cls)
    api.helper = MagicMock()
    api.cs_intel = intel or _FailingIntel()
    return api


def test_should_raise_api_error_when_mitre_query_returns_http_error():
    with pytest.raises(CrowdStrikeAPIError, match=r"^Server error \(500\)$"):
        _api(ActorsAPI).query_mitre_attacks(123)


def test_should_raise_api_error_when_vulnerability_details_return_http_error():
    with pytest.raises(CrowdStrikeAPIError, match=r"^Server error \(500\)$"):
        _api(VulnerabilitiesAPI).get_vulnerabilities(["id-1"])


def test_should_return_no_ttp_when_mitre_query_is_forbidden():
    api = _api(ActorsAPI, _ForbiddenIntel())

    body = api.query_mitre_attacks(123)

    assert body.get("resources", []) == []
    api.helper.connector_logger.warning.assert_called_once()


def test_should_return_no_details_when_vulnerability_details_are_forbidden():
    api = _api(VulnerabilitiesAPI, _ForbiddenIntel())

    body = api.get_vulnerabilities(["id-1"])

    assert body.get("resources", []) == []
    api.helper.connector_logger.warning.assert_called_once()


def test_should_skip_invalid_ttp_entries_when_building_actor_attack_patterns(
    monkeypatch,
):
    create_attack_pattern = MagicMock(side_effect=lambda **kwargs: kwargs["mitre_id"])
    monkeypatch.setattr(
        actor_importer_module, "create_attack_pattern", create_attack_pattern
    )
    importer = ActorImporter.__new__(ActorImporter)
    importer.helper = MagicMock()
    importer.author = MagicMock()
    importer.tlp_marking = MagicMock()
    importer.actors_api_cs = MagicMock()
    importer.actors_api_cs.query_mitre_attacks.return_value = {
        "resources": [None, "actor_TA0001_T1190", "malformed", "actor_TA0002_X1"]
    }

    result = importer._get_and_create_attack_patterns({"id": "actor-1", "name": "A"})

    assert result == ["T1190"]
    importer.helper.log_warning.assert_called_once()
    importer.helper.connector_logger.error.assert_not_called()


def test_should_raise_api_error_when_report_entities_return_http_error():
    with pytest.raises(CrowdStrikeAPIError, match=r"^Server error \(500\)$"):
        _api(ReportsAPI).get_report_entities(["x"], ["__full__"])
