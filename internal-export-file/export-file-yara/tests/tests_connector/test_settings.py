from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalExportFileConnectorSettings,
    ConfigValidationError,
)
from export_file_yara_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
}


def _build(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build settings from a fake dict instead of env vars or config files."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_should_be_internal_export_file_connector_settings():
    assert issubclass(ConnectorSettings, BaseInternalExportFileConnectorSettings)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "text/yara+plain, text/other",
                    "log_level": "error",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    settings = _build(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "ExportFileYARA"
    assert settings.connector.scope == ["text/yara+plain"]
    assert settings.connector.log_level == "error"
    assert settings.connector.type == "INTERNAL_EXPORT_FILE"


def test_settings_should_default_connector_id():
    settings = _build(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "9bd82386-3539-4573-9f6f-3fd21bb8a914"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {"opencti": {"url": "http://localhost:8080"}},
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"id": 123},
            },
            id="invalid_connector_id_type",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _build(settings_dict)
    assert "Error validating configuration" in str(err)
