from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import BaseConfigModel, ConfigValidationError
from connectors_sdk.models.enums import TLPLevel


def _fake_settings(settings_dict: dict[str, Any]) -> type[ConnectorSettings]:
    class FakeConnectorSettings(ConnectorSettings):
        """Load a fake config dict instead of config.yml, .env or env vars."""

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "Artifact",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:RED",
                },
                "vmray_analyzer": {
                    "server": "https://eu.cloud.vmray.com",
                    "api_key": "test-api-key",
                    "shareable": True,
                    "reanalyze": False,
                    "default_color": "#000000",
                    "classifications_color": "#111111",
                    "threat_names_color": "#222222",
                    "default_tlp": "TLP:GREEN",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "vmray_analyzer": {"api_key": "test-api-key"},
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    # Given: Valid input
    FakeConnectorSettings = _fake_settings(settings_dict)

    # When: We create a ConnectorSettings instance with valid input data
    settings = FakeConnectorSettings()

    # Then: The ConnectorSettings instance should be created successfully
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.vmray_analyzer, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    # Given: Only the required fields
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "vmray_analyzer": {"api_key": "test-api-key"},
        }
    )

    # When: We create a ConnectorSettings instance
    settings = FakeConnectorSettings()

    # Then: The defaults apply
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.id == "6aa5275f-e1dc-4e9e-9a32-de603e192bcd"
    assert settings.connector.name == "VMRay Analyzer"
    assert settings.connector.scope == ["Artifact"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.vmray_analyzer.api_key.get_secret_value() == "test-api-key"
    assert settings.vmray_analyzer.server == "https://us.cloud.vmray.com"
    assert settings.vmray_analyzer.shareable is False
    assert settings.vmray_analyzer.reanalyze is True
    assert settings.vmray_analyzer.default_color == "#54483b"
    assert settings.vmray_analyzer.classifications_color == "#54483b"
    assert settings.vmray_analyzer.threat_names_color == "#0059f7"
    assert settings.vmray_analyzer.default_tlp == "TLP:CLEAR"


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param("tlp:green", "TLP:GREEN", id="lower_case_with_prefix"),
        pytest.param("amber", "TLP:AMBER", id="without_prefix"),
        pytest.param(" TLP:WHITE ", "TLP:WHITE", id="with_spaces"),
    ],
)
def test_settings_should_normalize_default_tlp(value, expected):
    # Given: A default TLP in a loose format
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "vmray_analyzer": {"api_key": "test-api-key", "default_tlp": value},
        }
    )

    # When: We create a ConnectorSettings instance
    settings = FakeConnectorSettings()

    # Then: The marking is normalized to the TLP:LEVEL form
    assert settings.vmray_analyzer.default_tlp == expected


def test_settings_should_migrate_deprecated_max_tlp():
    # Given: The deprecated VMRAY_ANALYZER_MAX_TLP variable
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "vmray_analyzer": {"api_key": "test-api-key", "max_tlp": "TLP:RED"},
        }
    )

    # When: We create a ConnectorSettings instance
    with pytest.warns(UserWarning):
        settings = FakeConnectorSettings()

    # Then: The value is moved to CONNECTOR_MAX_TLP
    assert settings.connector.max_tlp == TLPLevel.RED


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "vmray_analyzer": {},
            },
            id="missing_vmray_analyzer_api_key",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "vmray_analyzer": {
                    "api_key": "test-api-key",
                    "default_tlp": "TLP:ANBER",
                },
            },
            id="invalid_vmray_analyzer_default_tlp",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"max_tlp": "TLP:PURPLE"},
                "vmray_analyzer": {"api_key": "test-api-key"},
            },
            id="invalid_connector_max_tlp",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    # Given: Invalid input
    FakeConnectorSettings = _fake_settings(settings_dict)

    # When/Then: We create a ConnectorSettings instance with invalid input data
    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration.") in str(err)
