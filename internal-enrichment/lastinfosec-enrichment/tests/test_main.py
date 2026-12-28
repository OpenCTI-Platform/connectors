from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` with fixed values, without env/config vars."""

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
                    "name": "LastInfoSec Enrichment",
                    "scope": "StixFile,Domain-Name,Hostname,Url",
                    "log_level": "error",
                    "auto": False,
                },
                "lastinfosec": {
                    "api_key_cti": "test-api-key",
                },
                "proxy": {
                    "http": "http://proxy.local:3128",
                    "https": "http://proxy.local:3129",
                },
            }
        )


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
    assert helper.connect_name == "LastInfoSec Enrichment"
    assert helper.connect_scope == "StixFile,Domain-Name,Hostname,Url"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr("lastinfosec.ConnectorSettings", StubConnectorSettings)
    from lastinfosec import LastInfoSecEnrichment

    connector = LastInfoSecEnrichment()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    assert connector.lastinfosec_apikey == "test-api-key"
    assert connector.proxy_http == "http://proxy.local:3128"
    assert connector.proxy_https == "http://proxy.local:3129"


def test_connector_skips_entities_above_max_tlp(
    mock_opencti_connector_helper, monkeypatch
):
    monkeypatch.setattr("lastinfosec.ConnectorSettings", StubConnectorSettings)
    post = MagicMock()
    monkeypatch.setattr("lastinfosec.requests.post", post)
    from lastinfosec import LastInfoSecEnrichment

    connector = LastInfoSecEnrichment()
    data = {
        "enrichment_entity": {
            "id": "observable-id",
            "observable_value": "example.com",
            "objectMarking": [{"definition_type": "TLP", "definition": "TLP:RED"}],
        }
    }

    result = connector._process_message(data)

    assert "greater than MAX TLP" in result
    post.assert_not_called()
