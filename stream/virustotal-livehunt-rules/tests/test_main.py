import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings
from virustotal_livehunt import VTConnector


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
    Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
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
                    "scope": "yara",
                    "log_level": "error",
                    "live_stream_id": "live-stream-id",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                },
                "virustotal_livehunt": {
                    "token": "test-vt-token",
                    "notification_emails": '["user1@example.com"]',
                    "shared_owners": '["user1", "user2"]',
                },
            }
        )


def test_connector_settings_is_instantiated():
    """`ConnectorSettings` can be instantiated and `to_helper_config` returns a dict."""
    settings = StubConnectorSettings()

    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    """`OpenCTIConnectorHelper` can be built from `settings.to_helper_config()`."""
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "Test Connector"
    assert helper.connect_scope == "yara"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live-stream-id"
    assert helper.connect_live_stream_listen_delete is True
    assert helper.connect_live_stream_no_dependencies is True


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    """`VTConnector` builds its settings, its helper and its client from them."""
    monkeypatch.setattr("virustotal_livehunt.ConnectorSettings", StubConnectorSettings)
    mock_client_class = MagicMock()
    monkeypatch.setattr("virustotal_livehunt.VirusTotalClient", mock_client_class)

    connector = VTConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    assert connector.helper.connect_live_stream_id == "live-stream-id"
    assert connector.token == "test-vt-token"
    assert connector.notification_emails == '["user1@example.com"]'
    assert connector.shared_owners == ["user1", "user2"]
    mock_client_class.assert_called_once_with(
        connector.helper, VTConnector._API_URL, "test-vt-token"
    )
    assert connector.client == mock_client_class.return_value


class DefaultsConnectorSettings(StubConnectorSettings):
    """Settings with only the required values, so the defaults of `settings.py` apply."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "live_stream_id": "live-stream-id",
                },
                "virustotal_livehunt": {
                    "token": "test-vt-token",
                },
            }
        )


def test_connector_accepts_the_default_list_settings(
    mock_opencti_connector_helper, monkeypatch
):
    """The defaults of the list settings give no owner and no notification email."""
    monkeypatch.setattr(
        "virustotal_livehunt.ConnectorSettings", DefaultsConnectorSettings
    )

    connector = VTConnector()
    captured = {}
    monkeypatch.setattr(
        connector.client,
        "_query",
        lambda method, url, payload=None: captured.update(payload=payload),
    )
    connector.client.create_vt_livehunt_rule(
        "rule", "rule test {condition: true}", connector.notification_emails
    )

    assert connector.shared_owners == []
    assert connector.notification_emails == "[]"
    assert (
        json.loads(captured["payload"])["data"]["attributes"]["notification_emails"]
        == []
    )
