from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel


def test_settings_should_be_internal_enrichment_connector_settings():
    """
    Test that `ConnectorSettings` is an implementation of `BaseInternalEnrichmentConnectorSettings`
    (from `connectors-sdk`), the settings base class dedicated to `INTERNAL_ENRICHMENT` connectors.
    """
    assert (
        issubclass(ConnectorSettings, BaseInternalEnrichmentConnectorSettings) is True
    )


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
                    "scope": "IPv4-Addr",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:CLEAR",
                },
                "rogue22": {
                    "api_base_url": "http://test.com",
                    "api_key": "test-api-key",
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
                "rogue22": {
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
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake but valid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    # Given: Valid input
    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    # When: We create an ConnectorSettings instance with valid input data
    settings = FakeConnectorSettings()

    # Then: The ConnectorSettings instance should be created successfully
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.rogue22, BaseConfigModel) is True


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
                    "scope": "IPv4-Addr",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:CLEAR",
                },
                "rogue22": {
                    "api_base_url": "http://test.com",
                    "api_key": "test-api-key",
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
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "IPv4-Addr",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:CLEAR",
                },
                "rogue22": {
                    "api_base_url": "http://test.com",
                    # "api_key" is missing, and has no default -- must raise.
                },
            },
            "rogue22.api_key",
            id="missing_rogue22_api_key",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake and invalid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration") in str(err)


def test_settings_should_use_the_connector_max_tlp_default():
    """Test that the connector changes the SDK default of `max_tlp`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "rogue22": {"api_key": "test-api-key"},
                }
            )

    # When: the settings have no max TLP
    settings = FakeConnectorSettings()

    # Then: the default of the connector is used
    assert settings.connector.max_tlp == TLPLevel.AMBER_STRICT


def _settings(rogue22: dict[str, Any]) -> ConnectorSettings:
    """Build settings with the given `rogue22` section."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "rogue22": {"api_key": "test-api-key", **rogue22},
                }
            )

    return FakeConnectorSettings()


def test_settings_should_enrich_both_address_families_by_default():
    """Test that the default scope covers IPv4 and IPv6 addresses."""
    assert _settings({}).connector.scope == ["IPv4-Addr", "IPv6-Addr"]


def test_settings_should_have_safe_defaults():
    """Test the defaults of the Rogue22 options."""
    rogue22 = _settings({}).rogue22
    assert str(rogue22.api_base_url) == "https://api.rogue22.net/v1"
    assert rogue22.indicator_ttl_hours == 48
    assert rogue22.create_autonomous_system and rogue22.create_country
    assert rogue22.create_attack_pattern and rogue22.create_note


@pytest.mark.parametrize("hours", [0, 721])
def test_settings_should_refuse_an_indicator_ttl_out_of_range(hours):
    """Test that `indicator_ttl_hours` must be between 1 and 720."""
    with pytest.raises(ConfigValidationError):
        _settings({"indicator_ttl_hours": hours})
