from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import BaseConfigModel, ConfigValidationError
from pydantic import SecretStr

VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"id": "connector-id", "scope": "test, connector"},
    "cyfirma": {"api_base_url": "http://test.com", "api_key": "test-api-key"},
}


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
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "cyfirma": {
                    "api_base_url": "http://test.com",
                    "api_key": "test-api-key",
                    "tlp_level": "clear",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "scope": "test, connector",
                },
                "cyfirma": {
                    "api_base_url": "http://test.com",
                    "api_key": "test-api-key",
                },
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) accepts valid input.
    """

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    settings = FakeConnectorSettings()

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.cyfirma, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param(
            {},
            "settings",
            id="empty_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:PORT",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "cyfirma": {
                    "api_base_url": "http://test.com",
                    "api_key": "test-api-key",
                    "tlp_level": "clear",
                },
            },
            "opencti.url",
            id="invalid_opencti_url",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "cyfirma": {
                    "api_base_url": "http://test.com",
                },
            },
            "cyfirma.api_key",
            id="missing_cyfirma_api_key",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "cyfirma": {
                    "api_base_url": "http://test.com",
                    "api_key": "test-api-key",
                    "look_back_days": 8,
                },
            },
            "cyfirma.look_back_days",
            id="invalid_cyfirma_look_back_days",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    """

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration") in str(err.value)


def test_settings_should_provide_catalog_defaults():
    """
    Test that the connector section is fully optional (catalog / composer deployment).
    """

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "cyfirma": {
                        "api_base_url": "http://test.com",
                        "api_key": "test-api-key",
                    },
                }
            )

    settings = FakeConnectorSettings()

    assert settings.connector.id == "9e53b238-260c-48d8-86af-d745bf4b1a52"
    assert settings.connector.name == "CYFIRMA"
    assert settings.connector.scope == ["cyfirma"]
    assert settings.connector.type == "EXTERNAL_IMPORT"
    assert settings.connector.duration_period.total_seconds() == 3600
    assert settings.cyfirma.look_back_days == 7
    assert settings.cyfirma.tlp_level == "clear"


def test_api_key_is_secret():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(VALID_SETTINGS_DICT)  # reuse your valid dict

    settings = FakeConnectorSettings()

    assert isinstance(settings.cyfirma.api_key, SecretStr)
    assert settings.cyfirma.api_key.get_secret_value() == "test-api-key"
    assert "test-api-key" not in repr(settings.cyfirma)
    assert "test-api-key" not in settings.cyfirma.model_dump_json()
