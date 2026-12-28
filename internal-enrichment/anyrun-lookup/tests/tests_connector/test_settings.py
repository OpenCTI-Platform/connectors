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
    "anyrun": {
        "api_key": "test-api-key",
    },
}


def _make_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "StixFile,Url",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "amber",
                },
                "anyrun": {
                    "api_key": "test-api-key",
                    "lookup_depth": 30,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _make_settings(settings_dict)

    assert settings.anyrun.api_key.get_secret_value() == "test-api-key"


def test_settings_should_apply_defaults():
    settings = _make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "ANY.RUN task"
    assert settings.connector.scope == ["Artifact", "Url"]
    assert settings.connector.auto is False
    assert settings.anyrun.lookup_depth == 90


def test_settings_should_default_connector_id():
    settings = _make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "df0a5fa7-b313-48ac-b0f4-eebe79162697"
    assert UUID(settings.connector.id).version == 4


def test_settings_should_have_no_max_tlp_by_default():
    settings = _make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.max_tlp is None


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "anyrun": {"api_key": "test-api-key"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"id": 123}},
            id="invalid_connector_id",
        ),
        pytest.param(
            {
                "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
                "anyrun": {"lookup_depth": 90},
            },
            id="missing_anyrun_api_key",
        ),
        pytest.param(
            {
                "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
                "anyrun": {"api_key": "test-api-key", "lookup_depth": "many"},
            },
            id="invalid_lookup_depth",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _make_settings(settings_dict)

    assert "Error validating configuration" in str(err)
