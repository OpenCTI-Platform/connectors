from typing import Any
from unittest.mock import MagicMock

import main
import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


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
    """Valid `ConnectorSettings` that reads no env var or file."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "CAPE",
                    "scope": "cape",
                    "log_level": "error",
                    "duration_period": "PT45M",
                },
                "cape": {
                    "api_url": "https://cape.example.com/apiv2/",
                    "base_url": "https://cape.example.com/",
                    "create_indicators": True,
                    "enable_network_traffic": True,
                    "enable_registry_keys": True,
                    "start_task_id": 12,
                    "report_score": 7,
                    "verify_ssl": False,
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
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "CAPE"
    assert helper.connect_scope == "cape"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr("main.ConnectorSettings", StubConnectorSettings)
    cuckoo = MagicMock()
    monkeypatch.setattr("main.cuckoo", cuckoo)

    connector = main.CapeConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    assert connector.cape_api_url == "https://cape.example.com/apiv2/"
    assert connector.cape_url == "https://cape.example.com/"
    assert connector.create_indicators is True
    assert connector.EnableNetTraffic is True
    assert connector.EnableRegKeys is True
    assert connector.start_id == 12
    assert connector.report_score == 7
    assert connector.get_interval() == 45 * 60
    cuckoo.assert_called_once_with(
        connector.helper, "https://cape.example.com/apiv2/", False
    )
