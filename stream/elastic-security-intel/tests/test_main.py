from copy import deepcopy
from typing import Any
from unittest.mock import MagicMock

import pytest
from elastic_security_intel_connector import ElasticSecurityIntelConnector
from elastic_security_intel_connector.api_handler import ElasticApiHandler
from elastic_security_intel_connector.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper

STUB_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "name": "Elastic Security Intel",
        "scope": "elastic-security-intel",
        "log_level": "error",
        "live_stream_id": "live-stream-id",
        "live_stream_listen_delete": True,
        "live_stream_no_dependencies": True,
    },
    "elastic_security": {
        "url": "https://localhost:9200/",
        "api_key": "test-api-key",
        "client_cert": "/certs/client.pem",
        "client_key": "/certs/client.key",
        "ca_cert": "/certs/ca.pem",
        "verify_ssl": True,
        "index_name": "logs-ti_custom_opencti.indicator",
        "kibana_url": "https://localhost:5601/",
        "opencti_external_url": "https://opencti.example.com/",
        "indicator_expire_time": 90,
        "batch_size": 50,
    },
}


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
def mock_elastic_api(monkeypatch):
    """Mock the Elastic API calls made when the connector starts."""
    monkeypatch.setattr(
        ElasticApiHandler, "test_connection", MagicMock(return_value=True)
    )
    monkeypatch.setattr(
        ElasticApiHandler, "setup_index_template", MagicMock(return_value=True)
    )


class StubConnectorSettings(ConnectorSettings):
    """
    Subclass of `ConnectorSettings` for testing purpose.
    It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
    """

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(deepcopy(STUB_SETTINGS_DICT))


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
    assert helper.connect_name == "Elastic Security Intel"
    assert helper.connect_scope == "elastic-security-intel"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live-stream-id"


def test_connector_is_instantiated(
    monkeypatch, mock_opencti_connector_helper, mock_elastic_api
):
    monkeypatch.setattr(
        "elastic_security_intel_connector.connector.ConnectorSettings",
        StubConnectorSettings,
    )

    connector = ElasticSecurityIntelConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    assert connector.helper.connect_live_stream_id == "live-stream-id"
    api = connector.api
    assert api.config is connector.config
    assert api.elastic_url == "https://localhost:9200"
    assert api.headers["Authorization"] == "ApiKey test-api-key"
    assert api.cert == ("/certs/client.pem", "/certs/client.key")
    assert api._get_verify_config() == "/certs/ca.pem"
    assert api.index_name == "logs-ti_custom_opencti.indicator"
    assert api.opencti_url == "https://opencti.example.com"
    assert api._get_kibana_url() == "https://localhost:5601"


def test_api_handler_should_fall_back_to_opencti_url():
    settings_dict = {
        "opencti": STUB_SETTINGS_DICT["opencti"],
        "connector": STUB_SETTINGS_DICT["connector"],
        "elastic_security": {
            "url": "https://localhost:9200",
            "api_key": "test-api-key",
        },
    }

    class MinimalStubConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(deepcopy(settings_dict))

    api = ElasticApiHandler(MagicMock(), MinimalStubConnectorSettings())

    assert api.opencti_url == "http://localhost:8080"
    assert api.cert is None
    assert api._get_verify_config() is True
    assert api._get_kibana_url() == "https://localhost:9200"
