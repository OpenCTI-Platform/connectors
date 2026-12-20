from typing import Any
from unittest.mock import MagicMock

import pytest
from internal_enrichment_connector.settings import ConnectorSettings
from intezer_sandbox import IntezerSandboxConnector
from pycti import OpenCTIConnectorHelper


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy dependencies of OpenCTIConnectorHelper, typically API calls to OpenCTI."""

    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


@pytest.fixture
def mock_intezer_client(monkeypatch):
    """Mock the Intezer API client so no request leaves the test."""
    client_class = MagicMock()
    monkeypatch.setattr("intezer_sandbox.IntezerApi", client_class)
    return client_class


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` reading a fake but valid config dict instead of env vars or `config.yml`."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "IntezerSandbox",
                    "scope": "Artifact",
                    "log_level": "info",
                    "auto": False,
                    "max_tlp": "TLP:AMBER",
                },
                "intezer_sandbox": {
                    "api_key": "test-api-key",
                    "family_color": "#0059f7",
                    "malicious_color": "#d90e18",
                    "trusted_color": "#06c93a",
                    "unknown_color": "#ffff00",
                    "suspicious_color": "#f79e00",
                },
            }
        )


def test_connector_settings_is_instantiated():
    """`ConnectorSettings` builds a helper config dict."""
    settings = StubConnectorSettings()

    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    """`OpenCTIConnectorHelper` reads its attributes from `to_helper_config()`."""
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "IntezerSandbox"
    assert helper.connect_scope == "Artifact"
    assert helper.connect_type == "INTERNAL_ENRICHMENT"
    assert helper.connect_auto is False
    assert helper.log_level == "INFO"


def test_connector_is_instantiated(mock_opencti_connector_helper, mock_intezer_client):
    """`IntezerSandboxConnector` built as in `main.py` uses the settings values."""
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    connector = IntezerSandboxConnector(config=settings, helper=helper)

    assert connector.config is settings
    assert connector.helper is helper
    mock_intezer_client.assert_called_once_with(api_key="test-api-key")
    assert connector.intezer_client is mock_intezer_client.return_value
    assert connector.octi_api_url == "http://localhost:8080"
    assert connector.family_color == "#0059f7"
    assert connector.malicious_color == "#d90e18"
    assert connector.trusted_color == "#06c93a"
    assert connector.unknown_color == "#ffff00"
    assert connector.suspicious_color == "#f79e00"
    assert connector.max_tlp == "TLP:AMBER"


def test_connector_checks_max_tlp_from_connector_section(
    mock_opencti_connector_helper, mock_intezer_client
):
    """The max TLP check uses `connector.max_tlp` in the `TLP:XXX` form pycti expects."""
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    connector = IntezerSandboxConnector(config=settings, helper=helper)
    connector._process_observable = MagicMock(return_value="processed")

    amber_message = {
        "enrichment_entity": {
            "objectMarking": [{"definition_type": "TLP", "definition": "TLP:AMBER"}]
        }
    }
    red_message = {
        "enrichment_entity": {
            "objectMarking": [{"definition_type": "TLP", "definition": "TLP:RED"}]
        }
    }

    assert connector._process_message(amber_message) == "processed"
    with pytest.raises(ValueError, match="greater than MAX TLP"):
        connector._process_message(red_message)
