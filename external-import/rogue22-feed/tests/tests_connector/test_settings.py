from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorSettings,
    ConfigValidationError,
)


def test_settings_should_be_external_import_connector_settings():
    """
    Test that `ConnectorSettings` is an implementation of `BaseExternalImportConnectorSettings`
    (from `connectors-sdk`), the settings base class dedicated to `EXTERNAL_IMPORT` connectors.
    """
    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings) is True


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
                    "scope": "Indicator,IPv4-Addr,IPv6-Addr",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "rogue22_feed": {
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
                "rogue22_feed": {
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

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    settings = FakeConnectorSettings()

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.rogue22_feed, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:PORT",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "Indicator,IPv4-Addr,IPv6-Addr",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "rogue22_feed": {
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
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "Indicator,IPv4-Addr,IPv6-Addr",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "rogue22_feed": {
                    "tlp_level": "clear",
                    # "api_key" is missing, and has no default -- must raise.
                },
            },
            "rogue22_feed.api_key",
            id="missing_rogue22_feed_api_key",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake and invalid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    :param field_name: The dotted path (e.g. "rogue22_feed.api_key") of the field expected to fail validation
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

    assert "Error validating configuration" in str(err.value)
    # The original pydantic error, naming the exact field that failed, is kept
    # as this exception's `__cause__` (see `ConnectorSettings.__init__`).
    assert field_name in str(err.value.__cause__)


def _settings(section: dict[str, Any]) -> ConnectorSettings:
    """Build settings with the given `rogue22_feed` section."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "rogue22_feed": {"api_key": "test-api-key", **section},
                }
            )

    return FakeConnectorSettings()


def test_settings_should_default_to_the_high_confidence_core_list():
    """Test the defaults: 80+ confidence, 3+ sensors, one day, amber+strict."""
    cfg = _settings({}).rogue22_feed
    assert cfg.min_confidence == 80 and cfg.min_sensors == 3 and cfg.window_days == 1
    assert cfg.min_attempts == 3 and cfg.max_indicators == 5000
    assert cfg.indicator_ttl_hours == 48
    assert cfg.tlp_level == "amber+strict"
    assert str(cfg.api_base_url) == "https://api.rogue22.net/v1"


def test_settings_should_run_hourly_by_default():
    """Test that the connector runs once an hour (the list is rebuilt hourly)."""
    assert _settings({}).connector.duration_period.total_seconds() == 3600


@pytest.mark.parametrize(
    "section",
    [
        {"min_confidence": 101},
        {"min_confidence": -1},
        {"min_sensors": 0},
        {"window_days": 0},
        {"window_days": 91},
        {"indicator_ttl_hours": 721},
        {"max_indicators": 0},
    ],
)
def test_settings_should_refuse_out_of_range_values(section):
    """Test that out-of-range filters stop the connector at start-up."""
    with pytest.raises(ConfigValidationError):
        _settings(section)
