import runpy
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

MAIN_PATH = Path(__file__).parent.parent / "src" / "pan-cortex-xsoar-intel.py"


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
    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "xsoar",
                    "log_level": "error",
                    "live_stream_id": "live-stream-id",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                    "consumer_count": 3,
                },
                "xsoar": {
                    "url": "https://xsoar.example.com/",
                    "key_id": "test-key-id",
                    "key": "test-key",
                    "ssl_verify": False,
                },
                "metrics": {"enable": True, "port": 9200, "addr": "127.0.0.1"},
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
    assert helper.connect_scope == "xsoar"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live-stream-id"
    assert helper.connect_live_stream_listen_delete is True
    assert helper.connect_live_stream_no_dependencies is True


def test_connector_is_instantiated(monkeypatch):
    """Run the entry point with the stub settings and check what it builds from them.

    The connector is wired in the `__main__` block of a module whose name is not
    importable, so the script is executed with `runpy`: the objects it creates
    are returned as module globals.
    """
    helper_class = MagicMock()
    helper_class.return_value.connect_live_stream_id = "live-stream-id"
    helper_class.return_value.connect_name = "Test Connector"
    start_http_server = MagicMock()
    # `runpy` re-imports these names, so patch their origin modules
    monkeypatch.setattr("settings.ConnectorSettings", StubConnectorSettings)
    monkeypatch.setattr("pycti.OpenCTIConnectorHelper", helper_class)
    monkeypatch.setattr("prometheus_client.start_http_server", start_http_server)
    monkeypatch.setattr("concurrent.futures.ThreadPoolExecutor", MagicMock())
    # Prometheus collectors are registered globally: do not leak them
    monkeypatch.setattr("prometheus_client.REGISTRY", MagicMock())
    monkeypatch.setattr(sys, "argv", [str(MAIN_PATH)])

    module_globals = runpy.run_path(str(MAIN_PATH), run_name="__main__")

    settings = StubConnectorSettings()
    helper_class.assert_called_once()
    assert helper_class.call_args.kwargs["config"] == settings.to_helper_config()
    xsoar_api = module_globals["xsoar_api"]
    assert xsoar_api.xsoar_url == "https://xsoar.example.com"
    assert xsoar_api.xsoar_key_id == "test-key-id"
    assert xsoar_api.xsoar_key == "test-key"
    assert xsoar_api.xsoar_ssl_verify is False
    assert module_globals["queue"].maxsize == 6
    start_http_server.assert_called_once_with(9200, addr="127.0.0.1")
