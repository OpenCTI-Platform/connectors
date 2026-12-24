from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from crowdsec import CrowdSecImporter
from crowdsec.client_api import CrowdSecClient
from crowdsec.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy parts of `OpenCTIConnectorHelper` (API, scheduler, metrics...)."""
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


DURATION_PERIOD = "PT24H"


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` with realistic values, without any env var or file."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "CrowdSec Import",
                    "scope": "IPv4-Addr,IPv6-Addr",
                    "log_level": "error",
                    "duration_period": DURATION_PERIOD,
                },
                "crowdsec": {
                    "key": "test-key",
                    "enrichment_threshold_per_import": 2000,
                    "max_tlp": "TLP:AMBER",
                    "tlp_level": "green",
                    "create_note": True,
                    "create_sighting": True,
                    "vulnerability_create_from_cve": True,
                    "min_delay_between_enrichments": 86400,
                    "last_enrichment_date_in_description": True,
                    "create_targeted_countries_sightings": False,
                    "indicator_create_from": "malicious,suspicious,known",
                    "attack_pattern_create_from_mitre": True,
                    "import_query_since": 24,
                    "import_query": 'behaviors.label:"SSH Bruteforce"',
                    "labels_scenario_name": True,
                    "labels_scenario_label": False,
                    "labels_scenario_color": "#2E2A14",
                    "labels_cve": True,
                    "labels_cve_color": "#800080",
                    "labels_behavior": False,
                    "labels_behavior_color": "#808000",
                    "labels_mitre": True,
                    "labels_mitre_color": "#000080",
                    "labels_reputation": True,
                    "labels_reputation_malicious_color": "#FF0000",
                    "labels_reputation_suspicious_color": "#FFA500",
                    "labels_reputation_safe_color": "#00BFFF",
                    "labels_reputation_known_color": "#808080",
                },
            }
        )


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "CrowdSec Import"
    assert helper.connect_scope == "IPv4-Addr,IPv6-Addr"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    connector = CrowdSecImporter(config=settings, helper=helper)

    assert connector.config is settings
    assert connector.helper is helper
    # The secret is unwrapped before reaching the HTTP client
    assert connector.client.session.headers["x-api-key"] == "test-key"
    assert (
        connector.tlp_marking.id
        == "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
    )


@pytest.mark.parametrize(
    "duration_period, expected",
    [("PT24H", timedelta(hours=24)), ("PT0S", timedelta(0))],
)
def test_run_schedules_the_process_with_the_duration_period_timedelta(
    mock_opencti_connector_helper, monkeypatch, duration_period, expected
):
    monkeypatch.setattr(f"{__name__}.DURATION_PERIOD", duration_period)
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    helper.schedule_iso = MagicMock()
    connector = CrowdSecImporter(config=settings, helper=helper)

    connector.run()

    helper.schedule_iso.assert_called_once_with(
        message_callback=connector.process_message,
        duration_period=expected,
    )


def _client_with_pages(pages):
    """Build a `CrowdSecClient` whose HTTP session returns the given JSON pages."""
    settings = StubConnectorSettings()
    client = CrowdSecClient(helper=MagicMock(), config=settings)
    responses = []
    for page in pages:
        response = MagicMock()
        response.json.return_value = page
        responses.append(response)
    client.session = MagicMock()
    client.session.get.side_effect = responses
    return client


def test_get_entities_follows_pagination():
    client = _client_with_pages(
        [
            {
                "items": [{"ip": "1.1.1.1"}],
                "_links": {"next": {"href": "/v2/smoke/search?page=2"}},
            },
            {"items": [{"ip": "2.2.2.2"}]},
        ]
    )

    entities = client.get_entities()

    assert set(entities) == {"1.1.1.1", "2.2.2.2"}
    assert client.session.get.call_count == 2
    assert client.session.get.call_args_list[1].args[0] == (
        "https://cti.api.crowdsec.net/v2/smoke/search?page=2"
    )


def test_get_entities_returns_empty_dict_on_request_failure():
    client = _client_with_pages([])
    client.session.get.side_effect = requests.RequestException("boom")

    assert client.get_entities() == {}
