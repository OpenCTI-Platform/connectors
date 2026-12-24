from typing import Any
from unittest.mock import MagicMock

import pytest
from harfanglab_incidents_connector import connector as connector_module
from harfanglab_incidents_connector.connector import HarfanglabIncidentsConnector
from harfanglab_incidents_connector.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` with realistic values from `docker-compose.yml`."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-opencti-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Harfanglab Incidents",
                    "scope": "harfanglab",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "harfanglab_incidents": {
                    "url": "https://console.changeme.com/",
                    "ssl_verify": True,
                    "token": "test-harfanglab-token",
                    "import_threats": True,
                    "alert_statuses": "new,investigating",
                    "alert_types": "yara,sigma,ioc",
                    "default_marking": "TLP:AMBER",
                    "default_score": 50,
                    "import_start_date": "2024-01-01",
                },
            }
        )


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-opencti-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "Test Harfanglab Incidents"
    assert helper.connect_scope == "harfanglab"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(connector_module, "ConnectorSettings", StubConnectorSettings)

    connector = HarfanglabIncidentsConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    assert connector.should_import_case_incidents is True
    assert connector.api.api_base_url == "https://console.changeme.com"
    assert connector.api.ssl_verify is True
    assert (
        connector.api.session.headers["Authorization"] == "Token test-harfanglab-token"
    )
    assert connector.converter_to_stix.marking_definition.name == "TLP:AMBER"
    assert (
        connector.last_import_datetime_value.isoformat() == "2024-01-01T00:00:00+00:00"
    )
