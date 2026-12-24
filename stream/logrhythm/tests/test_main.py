import runpy
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from logrhythm import LogrhythmConnector, LogrhythmList, Metrics
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

ENTRY_POINT_PATH = Path(__file__).parent.parent / "src" / "main.py"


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
                    "scope": "logrhythm",
                    "log_level": "error",
                    "live_stream_id": "live-stream-id",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                    "consumer_count": 3,
                },
                "logrhythm": {
                    "url": "https://logrhythm.example.com:8501/lr-admin-api/",
                    "token": "test-logrhythm-token",
                    "ssl_verify": True,
                    "entity": "Primary Site",
                    "list_name": "opencti",
                    "ignore_types": "label,marking-definition,identity",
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
    assert helper.connect_scope == "logrhythm"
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
    # Patch the names bound in the logrhythm module: main.py imports it, it is not re-executed
    monkeypatch.setattr("logrhythm.ThreadPoolExecutor", MagicMock())
    # Do not start the metrics server nor register metrics in the global registry
    start_http_server = MagicMock()
    monkeypatch.setattr("logrhythm.start_http_server", start_http_server)
    monkeypatch.setattr("logrhythm.Counter", MagicMock())
    monkeypatch.setattr("logrhythm.Gauge", MagicMock())

    entry_point = runpy.run_path(str(ENTRY_POINT_PATH), run_name="__main__")

    config = entry_point["config"]
    helper = entry_point["helper"]
    assert isinstance(config, StubConnectorSettings)
    assert helper.connect_id == config.connector.id
    assert helper.connect_live_stream_id == "live-stream-id"

    lr_list = entry_point["lr_list"]
    assert type(lr_list).__name__ == LogrhythmList.__name__
    assert lr_list.logrhythm_url == "https://logrhythm.example.com:8501/lr-admin-api"
    assert lr_list.logrhythm_token == "test-logrhythm-token"
    assert lr_list.logrhythm_entity == "Primary Site"
    assert lr_list.logrhythm_list_name == "opencti"
    assert lr_list.logrhythm_ssl_verify is True

    metrics = entry_point["metrics"]
    assert type(metrics).__name__ == Metrics.__name__
    assert metrics.name == "Test Connector"
    assert metrics.addr == "127.0.0.1"
    assert metrics.port == 9200
    start_http_server.assert_called_once_with(9200, addr="127.0.0.1")

    listen_stream.assert_called_once()
    connector = listen_stream.call_args.args[0].__self__
    assert type(connector).__name__ == LogrhythmConnector.__name__
    assert connector.helper is helper
    assert connector.logrhythm_list is lr_list
    assert connector.ignore_types == ["label", "marking-definition", "identity"]
    assert connector.consumer_count == 3
    assert connector.queue.maxsize == 6
    assert connector.metrics is metrics
