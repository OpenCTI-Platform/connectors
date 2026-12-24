import runpy
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest
from diode_import import DiodeImport
from pycti import OpenCTIConnectorHelper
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
    """Fake but valid `ConnectorSettings`, overriding `_load_config_dict`."""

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
                    "scope": "test, connector",
                    "log_level": "error",
                    "run_and_terminate": False,
                },
                "diode_import": {
                    "get_from_directory": True,
                    "get_from_directory_path": "/shared/diode",
                    "get_from_directory_retention": 3,
                    "get_from_s3": True,
                    "get_from_s3_bucket": "bucket",
                    "get_from_s3_folder": "folder",
                    "get_from_s3_retention": 5,
                    "s3_endpoint": "localhost",
                    "s3_port": 9000,
                    "s3_access_key": "access-key",
                    "s3_secret_key": "secret-key",
                    "s3_use_ssl": False,
                    "s3_bucket_region": "us-east-1",
                    "delete_after_import": False,
                    "applicant_mappings": "id1:id2,bad-entry,id3:id4",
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
    assert helper.connect_scope == "test,connector"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr("diode_import.ConnectorSettings", StubConnectorSettings)

    connector = DiodeImport()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    assert connector.get_from_directory_path == "/shared/diode"
    assert connector.get_from_directory_retention == 3
    assert connector.get_from_s3_bucket == "bucket"
    assert connector.get_from_s3_folder == "folder"
    assert connector.get_from_s3_retention == 5
    assert connector.delete_after_import is False
    assert connector.applicant_mappings == {"id1": "id2", "id3": "id4"}


def test_connector_unwraps_s3_secrets(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr("diode_import.ConnectorSettings", StubConnectorSettings)

    connector = DiodeImport()

    # Plain strings, not SecretStr, as they are passed to boto3
    assert connector.s3_access_key == "access-key"
    assert connector.s3_secret_key == "secret-key"
    assert connector.s3_endpoint == "localhost"
    assert connector.s3_port == 9000
    assert connector.s3_use_ssl is False
    assert connector.s3_bucket_region == "us-east-1"


def _run_main_with_isolated_config(monkeypatch, tmp_path):
    monkeypatch.setattr("time.sleep", MagicMock())
    # The SDK locates config.yml from `__main__.__file__`, which pytest does not set.
    # Point it under tmp_path so no local config.yml or .env can be found.
    monkeypatch.setattr(
        sys.modules["__main__"],
        "__file__",
        str(tmp_path / "src" / "diode_import.py"),
        raising=False,
    )

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("diode_import", run_name="__main__")

    return exc_info.value.code


def test_main_prints_only_field_paths_and_exits_1(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("OPENCTI_URL", raising=False)
    monkeypatch.setenv("OPENCTI_TOKEN", "super-secret-token-value")
    monkeypatch.setenv("DIODE_IMPORT_S3_SECRET_KEY", "super-secret-s3-key-value")

    assert _run_main_with_isolated_config(monkeypatch, tmp_path) == 1

    captured = capsys.readouterr()
    assert "opencti.url: missing" in captured.err
    assert "super-secret" not in captured.out + captured.err


def test_main_prints_traceback_on_other_startup_failure(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-token")
    monkeypatch.setattr(
        "pycti.OpenCTIConnectorHelper", MagicMock(side_effect=OSError("boom"))
    )

    assert _run_main_with_isolated_config(monkeypatch, tmp_path) == 1

    assert "Traceback" in capsys.readouterr().err
