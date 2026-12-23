from typing import Any
from unittest.mock import MagicMock

import pytest
import qradar
from pycti import OpenCTIConnectorHelper
from qradar import QRadarConnector
from settings import ConnectorSettings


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
    """Settings with a fake but valid config dict, instead of env/config file values."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test QRadar",
                    "scope": "qradar",
                    "log_level": "error",
                    "live_stream_id": "live",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                },
                "qradar": {
                    "url": "https://qradar.test/",
                    "token": "test-qradar-token",
                    "ssl_verify": False,
                    "reference_name": "Test",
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
    assert helper.connect_name == "Test QRadar"
    assert helper.connect_scope == "qradar"
    assert helper.log_level == "ERROR"
    assert helper.connect_live_stream_id == "live"
    assert helper.connect_live_stream_listen_delete is True
    assert helper.connect_live_stream_no_dependencies is True


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(qradar, "ConnectorSettings", StubConnectorSettings)
    get_response = MagicMock()
    get_response.json.return_value = []
    post_response = MagicMock()
    post_response.json.return_value = {"id": 1}
    mock_get = MagicMock(return_value=get_response)
    mock_post = MagicMock(return_value=post_response)
    monkeypatch.setattr(qradar.requests, "get", mock_get)
    monkeypatch.setattr(qradar.requests, "post", mock_post)

    connector = QRadarConnector()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    assert connector.qradar_url == "https://qradar.test"
    assert connector.qradar_ssl_verify is False
    assert connector.qradar_token == "test-qradar-token"
    assert connector.headers == {"SEC": "test-qradar-token"}
    assert connector.collection_sets["ipv4-addr"]["name"] == "Test - IPv4 Addresses"
    assert mock_get.call_args.kwargs["verify"] is False


def test_main_does_not_print_secrets_on_invalid_config(monkeypatch, capsys):
    class InvalidConnectorSettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"token": "super-secret-token-value"},
                    "connector": {"live_stream_id": "live"},
                    "qradar": {
                        "url": "https://qradar.test",
                        "token": "super-secret-qradar-value",
                    },
                }
            )

    monkeypatch.setattr(qradar, "ConnectorSettings", InvalidConnectorSettings)
    monkeypatch.setattr(qradar.time, "sleep", MagicMock())

    with pytest.raises(SystemExit) as exc_info:
        qradar.main()

    output = capsys.readouterr()
    assert exc_info.value.code == 1
    assert "opencti.url: missing" in output.err
    assert "super-secret" not in output.out + output.err


def test_main_prints_traceback_on_other_startup_failure(monkeypatch, capsys):
    monkeypatch.setattr(qradar, "QRadarConnector", MagicMock(side_effect=OSError("x")))
    monkeypatch.setattr(qradar.time, "sleep", MagicMock())

    with pytest.raises(SystemExit) as exc_info:
        qradar.main()

    assert exc_info.value.code == 1
    assert "Traceback" in capsys.readouterr().err
