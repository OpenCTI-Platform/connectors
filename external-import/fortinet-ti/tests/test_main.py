import runpy
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest
from fortinet import Fortinet
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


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


class StubConnectorSettings(ConnectorSettings):
    """Valid settings with the values of `docker-compose.yml`, no env or file read."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "FORTINET-TI",
                    "scope": "Fortinet",
                    "log_level": "error",
                    "duration_period": "PT24H",
                },
                "fortinet": {
                    "api_key": "test-api-key",
                    "url": "https://example.com/feed",
                    "ioc_score": 70,
                    "marking": "TLP:GREEN",
                },
            }
        )


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "FORTINET-TI"
    assert helper.connect_scope == "Fortinet"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr("fortinet.ConnectorSettings", StubConnectorSettings)

    connector = Fortinet()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    # The secret is unwrapped before it reaches the request headers.
    assert connector.fortinet_api_key == "test-api-key"
    assert connector.fortinet_url == "https://example.com/feed"
    assert connector.ioc_score == 70
    assert connector.fortinet_marking == "TLP:GREEN"


def _run_main_with_isolated_config(monkeypatch, tmp_path):
    monkeypatch.setattr("time.sleep", MagicMock())
    # The SDK locates config.yml from `__main__.__file__`, which pytest does not set.
    # Point it under tmp_path so no local config.yml or .env can be found.
    monkeypatch.setattr(
        sys.modules["__main__"],
        "__file__",
        str(tmp_path / "src" / "fortinet.py"),
        raising=False,
    )

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("fortinet", run_name="__main__")

    return exc_info.value.code


def test_main_prints_only_field_paths_and_exits_1(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("OPENCTI_URL", raising=False)
    monkeypatch.setenv("OPENCTI_TOKEN", "super-secret-token-value")
    monkeypatch.setenv("FORTINET_API_KEY", "super-secret-api-key-value")

    assert _run_main_with_isolated_config(monkeypatch, tmp_path) == 1

    captured = capsys.readouterr()
    assert "opencti.url: missing" in captured.err
    assert "super-secret" not in captured.out + captured.err


def test_main_prints_traceback_on_other_startup_failure(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-token")
    monkeypatch.setenv("FORTINET_API_KEY", "test-api-key")
    monkeypatch.setattr(
        "pycti.OpenCTIConnectorHelper", MagicMock(side_effect=OSError("boom"))
    )

    assert _run_main_with_isolated_config(monkeypatch, tmp_path) == 1

    assert "Traceback" in capsys.readouterr().err
