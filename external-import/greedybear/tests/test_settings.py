"""Unit tests for the GreedyBear connector settings (catalog migration)."""

from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from connector.settings import ConnectorSettings
from connectors_sdk import BaseExternalImportConnectorSettings, ConfigValidationError

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {},
    "greedybear": {
        "api_base_url": "https://greedybear.example.com",
    },
}


def _settings_class(config_dict: dict[str, Any]) -> type[ConnectorSettings]:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(config_dict)

    return FakeConnectorSettings


def test_settings_should_be_external_import_settings():
    """The settings MUST narrow the connector type through the SDK base class."""
    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings)


def test_settings_should_accept_minimal_input_without_connector_type():
    """Without CONNECTOR_TYPE nor CONNECTOR_ID, the settings MUST be valid."""
    settings = _settings_class(MINIMAL_VALID_SETTINGS_DICT)()

    assert settings.connector.type == "EXTERNAL_IMPORT"
    assert UUID(settings.connector.id).version == 4
    assert settings.connector.name == "GreedyBear"
    assert settings.connector.duration_period == timedelta(hours=6)
    assert settings.greedybear.api_key is None
    assert settings.to_helper_config()["connector"]["type"] == "EXTERNAL_IMPORT"


def test_settings_should_raise_without_api_base_url():
    """GREEDYBEAR_API_BASE_URL is required."""
    with pytest.raises(ConfigValidationError):
        _settings_class({**MINIMAL_VALID_SETTINGS_DICT, "greedybear": {}})()
