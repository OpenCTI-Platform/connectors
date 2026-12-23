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
