from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from tanium_incidents_connector import TaniumIncidentsConnector
from tanium_incidents_connector.settings import ConnectorSettings

SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Tanium Threat Response Incidents",
        "scope": "tanium",
        "log_level": "error",
        "duration_period": "PT12H",
    },
    "tanium_incidents": {
        "url": "https://tanium.example.com/api/",
        "url_console": "https://tanium.example.com/",
        "token": "test-tanium-token",
        "ssl_verify": False,
        "import_alerts": True,
        "import_start_date": "2024-01-01",
    },
}


class StubConnectorSettings(ConnectorSettings):
    """ConnectorSettings reading a fixed dict instead of the env or config.yml."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(SETTINGS_DICT)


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


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "Tanium Threat Response Incidents"
    assert helper.connect_scope == "tanium"
    assert helper.log_level == "ERROR"
    assert helper.connect_duration_period == "PT12H"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(
        "tanium_incidents_connector.connector.ConnectorSettings",
        StubConnectorSettings,
    )

    connector = TaniumIncidentsConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    # The secret is unwrapped and the trailing slash is removed.
    assert connector.api.token == "test-tanium-token"
    assert connector.api.url == "https://tanium.example.com/api"
    assert connector.api.ssl_verify is False
    assert connector.api.session.headers["session"] == "test-tanium-token"
    assert (
        connector._get_last_alert_date()
        == connector.config.tanium_incidents.import_start_date
    )
