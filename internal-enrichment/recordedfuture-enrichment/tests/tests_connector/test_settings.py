from typing import Any

import pytest
from connectors_sdk import BaseConfigModel, ConfigValidationError
from connectors_sdk.models.enums import TLPLevel
from rflib import ConnectorSettings


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "ipv4-addr, ipv6-addr, domain-name, url, stixfile, vulnerability",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:CLEAR",
                },
                "recorded_future": {
                    "token": "SecretStr",
                    "create_indicator_threshold": 42,
                    "vulnerability_enrichment_optional_fields": [
                        "aiInsights",
                        "cpe",
                        "risk",
                    ],
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "recorded_future": {
                    "token": "SecretStr",
                    "create_indicator_threshold": 42,
                    "vulnerability_enrichment_optional_fields": [
                        "aiInsights",
                        "cpe",
                        "risk",
                    ],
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
    assert isinstance(settings.recorded_future, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param({}, "settings", id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "ipv4-addr, ipv6-addr, domain-name, url, stixfile, vulnerability",
                    "log_level": "error",
                    "max_tlp": "TLP:CLEAR",
                },
                "recorded_future": {
                    "token": "SecretStr",
                    "create_indicator_threshold": 42,
                    "vulnerability_enrichment_optional_fields": [
                        "aiInsights",
                        "cpe",
                        "risk",
                    ],
                },
            },
            "opencti.token",
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "recorded_future": {"token": "  "},
            },
            "recorded_future.token",
            id="blank_recorded_future_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": 123456,
                    "name": "Test Connector",
                    "scope": "ipv4-addr, ipv6-addr, domain-name, url, stixfile, vulnerability",
                    "log_level": "error",
                    "max_tlp": "TLP:CLEAR",
                },
                "recorded_future": {
                    "token": "SecretStr",
                    "create_indicator_threshold": 42,
                    "vulnerability_enrichment_optional_fields": [
                        "aiInsights",
                        "cpe",
                        "risk",
                    ],
                },
            },
            "connector.id",
            id="invalid_connector_id",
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


def test_settings_should_migrate_deprecated_info_max_tlp_to_connector_max_tlp():
    """
    Test that the deprecated `recorded_future.info_max_tlp` (`RECORDED_FUTURE_INFO_MAX_TLP`)
    is migrated to `connector.max_tlp` (`CONNECTOR_MAX_TLP`).
    """

    # Given: A config dict that still sets info_max_tlp in the recorded_future section
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {},
                    "recorded_future": {
                        "token": "SecretStr",
                        "info_max_tlp": "TLP:RED",
                    },
                }
            )

    # When: The settings are loaded
    with pytest.warns(UserWarning, match="recorded_future.info_max_tlp"):
        settings = FakeConnectorSettings()

    # Then: The value is used as connector.max_tlp
    assert settings.connector.max_tlp == TLPLevel.RED
