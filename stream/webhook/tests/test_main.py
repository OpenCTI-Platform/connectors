import runpy
from pathlib import Path
from queue import Queue
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings
from webhook import Metrics, WebhookConnector, WebhookReference

WEBHOOK_SCRIPT = Path(__file__).parent.parent / "src" / "webhook.py"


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
                    "consumer_count": 3,
                },
                "webhook": {
                    "type": "URL",
                    "url": "https://webhook.example.com",
                    "auth_type": "TOKEN",
                    "header": "Authorization",
                    "token": "secret-token",
                },
                "metrics": {"enable": False, "addr": "127.0.0.1", "port": 9000},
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


def test_connector_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    reference = WebhookReference(
        url=settings.webhook.url,
        header=settings.webhook.header,
        auth_type=settings.webhook.auth_type,
        token=None,
        dest_type=settings.webhook.type,
    )
    metrics = MagicMock(spec=Metrics)

    connector = WebhookConnector(
        helper,
        webhook_reference=reference,
        queue=Queue(),
        consumer_count=settings.connector.consumer_count,
        metrics=metrics,
    )

    assert connector.helper == helper
    assert connector.webhook_reference == reference
    assert connector.consumer_count == 3


def test_main_wires_settings_and_unwraps_the_token(
    mock_opencti_connector_helper, monkeypatch
):
    """Run the entry point with the stub settings: the token must be sent in clear."""
    monkeypatch.setattr("settings.ConnectorSettings", StubConnectorSettings)
    monkeypatch.setattr(OpenCTIConnectorHelper, "listen_stream", MagicMock())
    monkeypatch.setattr("concurrent.futures.ThreadPoolExecutor", MagicMock())

    namespace = runpy.run_path(str(WEBHOOK_SCRIPT), run_name="__main__")

    assert namespace["helper"].connect_name == "Test Connector"
    assert namespace["consumer_count"] == 3
    assert namespace["queue"].maxsize == 6
    assert namespace["metrics"] is None
    reference = namespace["webhook_reference"]
    assert str(reference.url) == "https://webhook.example.com/"
    assert reference._headers["Authorization"] == "secret-token"
