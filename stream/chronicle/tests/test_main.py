import runpy
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

ENTRY_POINT_PATH = Path(__file__).parent.parent / "src" / "chronicle.py"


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
                    "scope": "chronicle",
                    "log_level": "error",
                    "live_stream_id": "live-stream-id",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                    "consumer_count": 3,
                },
                "chronicle": {
                    "url": "https://backstory.googleapis.com/",
                    "list_name": "opencti_indicators",
                    "project_id": "test-project",
                    "private_key_id": "test-private-key-id",
                    "private_key": "line1\\nline2",
                    "client_email": "test@test-project.iam.gserviceaccount.com",
                    "client_id": "123456789",
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token",
                    "auth_provider_cert": "https://www.googleapis.com/oauth2/v1/certs",
                    "client_cert_url": "https://www.googleapis.com/robot/v1/x509/test",
                    "ignore_types": "relationship,marking-definition,identity",
                },
                "metrics": {
                    "enable": True,
                    "port": 9200,
                    "addr": "127.0.0.1",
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
    assert helper.connect_scope == "chronicle"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live-stream-id"
    assert helper.connect_live_stream_listen_delete is True
    assert helper.connect_live_stream_no_dependencies is True


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    """Run the entry point with the stub settings and check the wiring of the values."""
    monkeypatch.setattr("settings.ConnectorSettings", StubConnectorSettings)
    # Do not listen to the stream nor start the consumer threads
    listen_stream = MagicMock()
    monkeypatch.setattr(OpenCTIConnectorHelper, "listen_stream", listen_stream)
    monkeypatch.setattr("concurrent.futures.ThreadPoolExecutor", MagicMock())
    # Do not load a real service account key
    from_service_account_info = MagicMock()
    monkeypatch.setattr(
        "google.oauth2.service_account.Credentials.from_service_account_info",
        from_service_account_info,
    )
    # Do not start the metrics server nor register metrics in the global registry
    start_http_server = MagicMock()
    monkeypatch.setattr("prometheus_client.start_http_server", start_http_server)
    monkeypatch.setattr("prometheus_client.Counter", MagicMock())
    monkeypatch.setattr("prometheus_client.Gauge", MagicMock())

    entry_point = runpy.run_path(str(ENTRY_POINT_PATH), run_name="__main__")

    settings = entry_point["settings"]
    helper = entry_point["helper"]
    assert isinstance(settings, StubConnectorSettings)
    assert helper.connect_id == settings.connector.id
    assert helper.connect_live_stream_id == "live-stream-id"

    # Secrets are unwrapped and the escaped newlines of the private key restored
    info = from_service_account_info.call_args.kwargs["info"]
    assert info["project_id"] == "test-project"
    assert info["private_key"] == "line1\nline2"
    assert info["private_key_id"] == "test-private-key-id"
    assert info["client_email"] == "test@test-project.iam.gserviceaccount.com"
    assert info["client_id"] == "123456789"
    assert info["auth_uri"] == "https://accounts.google.com/o/oauth2/auth"
    assert info["token_uri"] == "https://oauth2.googleapis.com/token"
    assert info["auth_provider_x509_cert_url"] == (
        "https://www.googleapis.com/oauth2/v1/certs"
    )
    assert info["client_x509_cert_url"] == (
        "https://www.googleapis.com/robot/v1/x509/test"
    )

    reference_set = entry_point["reference_set"]
    assert reference_set.url == "https://backstory.googleapis.com"
    assert reference_set.list_name == "opencti_indicators"
    assert reference_set.credentials is from_service_account_info.return_value

    metrics = entry_point["metrics"]
    assert metrics.name == "Test Connector"
    assert metrics.addr == "127.0.0.1"
    assert metrics.port == 9200
    start_http_server.assert_called_once_with(9200, addr="127.0.0.1")

    listen_stream.assert_called_once()
    connector = listen_stream.call_args.args[0].__self__
    assert connector.helper is helper
    assert connector.chronicle_reference is reference_set
    assert connector.ignore_types == ["relationship", "marking-definition", "identity"]
    assert connector.consumer_count == 3
    assert connector.queue.maxsize == 6
    assert connector.metrics is metrics
