from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from tanium_intel_connector import TaniumIntelConnector
from tanium_intel_connector.api_handler import TaniumApiHandler
from tanium_intel_connector.settings import ConnectorSettings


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
    """`ConnectorSettings` returning a fake but valid config dict."""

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
                "tanium_intel": {
                    "url": "https://tanium.example.com/api/v2/",
                    "url_console": "https://tanium.example.com",
                    "ssl_verify": False,
                    "token": "tanium-token",
                    "hashes_in_reputation": True,
                    "no_hashes_in_intels": True,
                    "auto_ondemand_scan": True,
                    "computer_groups": "1, 2",
                    "deploy_intel": True,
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
        "tanium_intel_connector.connector.ConnectorSettings", StubConnectorSettings
    )
    api_handler_class = MagicMock()
    monkeypatch.setattr(
        "tanium_intel_connector.connector.TaniumApiHandler", api_handler_class
    )

    connector = TaniumIntelConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    api_handler_class.assert_called_once_with(connector.helper, connector.config)
    assert connector.config.tanium_intel.computer_groups == ["1", "2"]


def test_api_handler_unwraps_secret_and_uses_settings(monkeypatch):
    """The Tanium token must reach the API as a plain string, not a masked SecretStr."""
    response = MagicMock()
    response.headers = {"content-type": "application/json"}
    response.json.return_value = {"data": [{"id": 7, "name": "OpenCTI"}]}
    requests_get = MagicMock(return_value=response)
    monkeypatch.setattr("tanium_intel_connector.api_handler.requests.get", requests_get)

    handler = TaniumApiHandler(MagicMock(), StubConnectorSettings())

    assert handler.get_url() == "https://tanium.example.com/api/v2"
    assert handler.source_id == "7"
    _, kwargs = requests_get.call_args
    assert requests_get.call_args.args[0].startswith(
        "https://tanium.example.com/api/v2/plugin/"
    )
    assert kwargs["headers"]["session"] == "tanium-token"
    assert kwargs["verify"] is False
