from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "test, connector",
        "log_level": "error",
        "run_and_terminate": True,
    },
    "diode_import": {
        "get_from_directory": False,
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
        "applicant_mappings": "id1:id2, id3:id4",
    },
}


def _settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _settings(settings_dict)

    assert isinstance(settings.to_helper_config(), dict)


def test_settings_should_apply_defaults():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Diode Import"
    assert settings.connector.scope == ["diode-import"]
    assert settings.connector.run_and_terminate is False
    assert settings.connector.duration_period is None
    assert settings.diode_import.get_from_directory is True
    assert settings.diode_import.get_from_directory_path is None
    assert settings.diode_import.get_from_directory_retention == 7
    assert settings.diode_import.get_from_s3 is False
    assert settings.diode_import.get_from_s3_bucket is None
    assert settings.diode_import.get_from_s3_folder == "connectors"
    assert settings.diode_import.get_from_s3_retention == 7
    assert settings.diode_import.s3_endpoint is None
    assert settings.diode_import.s3_port is None
    assert settings.diode_import.s3_access_key is None
    assert settings.diode_import.s3_secret_key is None
    assert settings.diode_import.s3_use_ssl is None
    assert settings.diode_import.s3_bucket_region is None
    assert settings.diode_import.delete_after_import is True
    assert settings.diode_import.applicant_mappings == []


def test_settings_should_default_connector_id():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "0f111f08-9337-4424-a978-5d72b1db6ccc"
    assert UUID(settings.connector.id).version == 4


def test_settings_should_parse_lists_and_secrets():
    settings = _settings(FULL_VALID_SETTINGS_DICT)

    assert settings.diode_import.applicant_mappings == ["id1:id2", "id3:id4"]
    assert settings.diode_import.s3_access_key.get_secret_value() == "access-key"
    assert settings.diode_import.s3_secret_key.get_secret_value() == "secret-key"
    assert "access-key" not in repr(settings.diode_import)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {"opencti": {"url": "http://localhost:8080"}}, id="missing_opencti_token"
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"id": 123}},
            id="connector_id_not_a_string",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "diode_import": {"get_from_directory_retention": "abc"},
            },
            id="retention_not_an_int",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "diode_import": {"get_from_directory_retention": -1},
            },
            id="directory_retention_negative",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "diode_import": {"get_from_s3_retention": -1},
            },
            id="s3_retention_negative",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "diode_import": {"s3_port": 0}},
            id="s3_port_too_low",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "diode_import": {"s3_port": 65536}},
            id="s3_port_too_high",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _settings(settings_dict)

    assert "Error validating configuration" in str(err.value)
