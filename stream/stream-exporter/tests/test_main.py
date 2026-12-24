from typing import Any
from unittest.mock import MagicMock

import pytest
from connector import StreamExporterConnector
from connector.settings import ConnectorSettings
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
                "queue": {"size": 10},
                "minio": {
                    "endpoint": "minio",
                    "port": 9000,
                    "bucket": "test-bucket",
                    "folder": "test-folder",
                    "access_key": "test-access-key",
                    "secret_key": "test-secret-key",
                    "secure": True,
                    "cert_check": False,
                },
                "write": {"every_sec": 10},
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
    minio_class = MagicMock()
    monkeypatch.setattr("connector.connector.ConnectorSettings", StubConnectorSettings)
    monkeypatch.setattr("connector.connector.Minio", minio_class)
    # `write_events` re-arms itself with a timer: do not start a real thread
    monkeypatch.setattr("connector.connector.threading.Timer", MagicMock())

    connector = StreamExporterConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    assert connector.queue.maxsize == 10
    assert connector.write_every == 10
    assert connector.minio_bucket == "test-bucket"
    assert connector.minio_folder == "test-folder"
    # Secrets are unwrapped before reaching the MinIO client
    minio_class.assert_called_once_with(
        "minio:9000",
        "test-access-key",
        "test-secret-key",
        secure=True,
        cert_check=False,
    )
