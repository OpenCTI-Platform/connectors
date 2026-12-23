import importlib
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

google_drive = importlib.import_module("google-drive")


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


def test_build_credentials_without_optional_fields(
    mock_opencti_connector_helper, monkeypatch
):
    class NoOptionalSettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "google_drive": {
                        "private_key": "test-private-key",
                        "client_email": "test@test-project.iam.gserviceaccount.com",
                        "folder_name": "Reports",
                        "report_author": "Test Author",
                    },
                }
            )

    monkeypatch.setattr(google_drive, "ConnectorSettings", NoOptionalSettings)

    credentials = google_drive.GoogleDrive().build_credentials()

    assert credentials["private_key_id"] is None
    assert credentials["project_id"] is None
    assert credentials["private_key"] == "test-private-key"


def test_build_credentials_unwraps_secrets(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(google_drive, "ConnectorSettings", StubConnectorSettings)

    credentials = google_drive.GoogleDrive().build_credentials()

    assert credentials["private_key_id"] == "test-private-key-id"
    assert credentials["private_key"] == "test-private-key"
    assert credentials["project_id"] == "test-project"


def test_build_credentials_decodes_escaped_newlines(
    mock_opencti_connector_helper, monkeypatch
):
    class EscapedKeySettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            config = {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "google_drive": {
                    "private_key": "-----BEGIN-----\\nabc\\n-----END-----\\n",
                    "client_email": "test@test-project.iam.gserviceaccount.com",
                    "folder_name": "Reports",
                    "report_author": "Test Author",
                },
            }
            return handler(config)

    monkeypatch.setattr(google_drive, "ConnectorSettings", EscapedKeySettings)

    credentials = google_drive.GoogleDrive().build_credentials()

    assert credentials["private_key"] == "-----BEGIN-----\nabc\n-----END-----\n"


def test_build_credentials_keeps_real_newlines(
    mock_opencti_connector_helper, monkeypatch
):
    class MultilineKeySettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            config = {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "google_drive": {
                    "private_key": "-----BEGIN-----\nabc\n-----END-----\n",
                    "client_email": "test@test-project.iam.gserviceaccount.com",
                    "folder_name": "Reports",
                    "report_author": "Test Author",
                },
            }
            return handler(config)

    monkeypatch.setattr(google_drive, "ConnectorSettings", MultilineKeySettings)

    credentials = google_drive.GoogleDrive().build_credentials()

    assert credentials["private_key"] == "-----BEGIN-----\nabc\n-----END-----\n"


@pytest.mark.parametrize(
    "folder_name, expected",
    [
        ("Reports", "Reports"),
        ("Analyst's Reports", "Analyst\\'s Reports"),
        ("back\\slash", "back\\\\slash"),
        ("a\\'b", "a\\\\\\'b"),
    ],
)
def test_escape_query_value(folder_name, expected):
    assert google_drive.escape_query_value(folder_name) == expected


def test_main_does_not_leak_secrets_on_invalid_settings(monkeypatch, capfd):
    class MissingUrlSettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"token": "super-secret-token-value"},
                    "google_drive": {
                        "private_key": "super-secret-private-key",
                        "client_email": "test@test-project.iam.gserviceaccount.com",
                        "folder_name": "Reports",
                        "report_author": "Test Author",
                    },
                }
            )

    monkeypatch.setattr(google_drive, "ConnectorSettings", MissingUrlSettings)

    with pytest.raises(SystemExit) as exit_info:
        google_drive.main()

    output = capfd.readouterr()
    assert exit_info.value.code == 1
    assert "opencti.url: missing" in output.err
    assert "super-secret" not in output.out + output.err


def test_main_prints_traceback_on_unexpected_failure(monkeypatch, capfd):
    def fail():
        raise RuntimeError("boom")

    monkeypatch.setattr(google_drive, "GoogleDrive", fail)

    with pytest.raises(SystemExit) as exit_info:
        google_drive.main()

    assert exit_info.value.code == 1
    assert "RuntimeError: boom" in capfd.readouterr().err
