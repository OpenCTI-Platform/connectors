from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from sekoia_intel_connector.connector import SekoiaIntelConnector
from sekoia_intel_connector.settings import ConnectorSettings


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
    """
    Subclass of `ConnectorSettings` for testing purpose.
    It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
    """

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
                    "name": "Test Connector",
                    "scope": "indicator",
                    "log_level": "error",
                    "live_stream_id": "live-stream-id",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                },
                "sekoia_intel": {
                    "url": "https://api.sekoia.io/v2/inthreat/ioc-collections/",
                    "apikey": "test-api-key",
                    "ioc_collection_uuid": "test-collection-uuid",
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
    assert helper.connect_scope == "indicator"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live-stream-id"
    assert helper.connect_live_stream_listen_delete is True
    assert helper.connect_live_stream_no_dependencies is True


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(
        "sekoia_intel_connector.connector.ConnectorSettings", StubConnectorSettings
    )

    connector = SekoiaIntelConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    assert connector.helper.connect_live_stream_id == "live-stream-id"
    assert connector.stix_converter.config is connector.config
    # The API client builds its session without any request, so it is not mocked:
    # this checks that the secret is unwrapped and the custom values reach it.
    assert connector.api_client.config is connector.config
    assert (
        connector.api_client.api_base_url
        == "https://api.sekoia.io/v2/inthreat/ioc-collections"
    )
    assert connector.api_client.collection_id == "test-collection-uuid"
    assert (
        connector.api_client.session.headers["Authorization"] == "Bearer test-api-key"
    )


@pytest.mark.parametrize(
    "opencti_url",
    [
        pytest.param("http://localhost", id="url_without_trailing_slash"),
        pytest.param("http://localhost/", id="url_with_trailing_slash"),
    ],
)
def test_indicator_link_has_a_single_slash(
    mock_opencti_connector_helper, monkeypatch, opencti_url
):
    class UrlConnectorSettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": opencti_url, "token": "test-token"},
                    "connector": {"live_stream_id": "live-stream-id"},
                    "sekoia_intel": {
                        "url": "https://api.sekoia.io/v2/inthreat/ioc-collections",
                        "apikey": "test-api-key",
                        "ioc_collection_uuid": "test-collection-uuid",
                    },
                }
            )

    monkeypatch.setattr(
        "sekoia_intel_connector.connector.ConnectorSettings", UrlConnectorSettings
    )
    connector = SekoiaIntelConnector()

    indicator = connector._instantiate_indicator(
        {
            "type": "indicator",
            "id": "indicator--00000000-0000-4000-8000-000000000000",
            "pattern_type": "stix",
            "pattern": "[ipv4-addr:value = '172.86.102.98']",
            "extensions": {"ext-id": {"id": "opencti-uuid"}},
        }
    )

    assert (
        indicator.opencti_url
        == "http://localhost/dashboard/observations/indicators/opencti-uuid"
    )
