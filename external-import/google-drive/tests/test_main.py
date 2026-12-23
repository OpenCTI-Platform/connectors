import importlib.util
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

# The entry module is named `google-drive.py`, which a plain import cannot load.
_MODULE_PATH = Path(__file__).parent.parent / "src" / "google-drive.py"
_spec = importlib.util.spec_from_file_location("google_drive", _MODULE_PATH)
google_drive = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(google_drive)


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
    """Fake but valid `ConnectorSettings`, bypassing env vars and `config.yml`."""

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
                    "duration_period": "PT10M",
                },
                "google_drive": {
                    "project_id": "test-project",
                    "private_key_id": "test-private-key-id",
                    "private_key": "test-private-key",
                    "client_email": "test@test-project.iam.gserviceaccount.com",
                    "client_id": "123456789",
                    "client_x509_cert_url": "https://example.com/x509",
                    "folder_name": "Reports",
                    "types": "application/pdf",
                    "report_author": "Test Author",
                    "report_type": "threat-report",
                    "report_marking": "TLP:RED",
                    "report_labels": "google-drive, import",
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
    assert helper.connect_name == "Test Connector"
    assert helper.connect_scope == "test,connector"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(google_drive, "ConnectorSettings", StubConnectorSettings)

    connector = google_drive.GoogleDrive()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    assert connector.default_marking == google_drive.stix2.TLP_RED
    assert connector.get_interval() == 600
    connector.helper.api.identity.create.assert_called_once_with(
        type="Organization", name="Test Author"
    )


def test_build_credentials_unwraps_secrets(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(google_drive, "ConnectorSettings", StubConnectorSettings)

    credentials = google_drive.GoogleDrive().build_credentials()

    assert credentials["private_key_id"] == "test-private-key-id"
    assert credentials["private_key"] == "test-private-key"
    assert credentials["project_id"] == "test-project"
