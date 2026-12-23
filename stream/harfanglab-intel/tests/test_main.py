from typing import Any
from unittest.mock import MagicMock

import pytest
from harfanglab_intel_connector import HarfanglabIntelConnector
from harfanglab_intel_connector.api_client import HarfanglabClient
from harfanglab_intel_connector.settings import ConnectorSettings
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


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` fed with a fake but valid config dict."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "live_stream_id": "live",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                },
                "harfanglab_intel": {
                    "url": "https://harfanglab.example.com/",
                    "ssl_verify": True,
                    "token": "harfanglab-token",
                    "source_list_name": "from_OpenCTI",
                    "remove_indicator": True,
                    "rule_maturity": "testing",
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
    assert helper.connect_name == "Test Connector"
    assert helper.connect_scope == "test,connector"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live"
    assert helper.connect_live_stream_listen_delete is True
    assert helper.connect_live_stream_no_dependencies is True


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(
        "harfanglab_intel_connector.connector.ConnectorSettings",
        StubConnectorSettings,
    )
    monkeypatch.setattr(
        "harfanglab_intel_connector.connector.HarfanglabClient", MagicMock()
    )

    connector = HarfanglabIntelConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    assert connector.stix_converter.config is connector.config
    assert connector.config.harfanglab_intel.remove_indicator is True
    assert connector.config.harfanglab_intel.rule_maturity == "testing"


def test_api_client_unwraps_the_secret_token(monkeypatch):
    monkeypatch.setattr(HarfanglabClient, "_set_source_lists_ids", MagicMock())

    client = HarfanglabClient(MagicMock(), StubConnectorSettings())

    assert client.session.headers["Authorization"] == "Token harfanglab-token"
    assert client.api_base_url == "https://harfanglab.example.com"
