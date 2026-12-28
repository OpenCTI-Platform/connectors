from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import BaseConfigModel, ConfigValidationError
from connectors_sdk.models.enums import TLPLevel

VALID_TOKEN = "abcdef12345678"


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
                    "scope": "IPv4-Addr,Domain-Name",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:AMBER",
                },
                "hostio": {
                    "token": VALID_TOKEN,
                    "limit": 10,
                    "labels": "hostio,osint",
                    "marking_refs": "TLP:GREEN",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "hostio": {"token": VALID_TOKEN},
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
    assert isinstance(settings.hostio, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    # Given: Only the required fields
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "hostio": {"token": VALID_TOKEN},
        }
    )

    # When: We create a ConnectorSettings instance
    settings = FakeConnectorSettings()

    # Then: The defaults of the former environment-based configuration apply
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.name == "hostio"
    assert settings.connector.scope == ["IPv4-Addr", "Domain-Name", "IPv6-Addr"]
    assert settings.connector.max_tlp == TLPLevel.WHITE
    assert settings.hostio.limit == 5
    assert settings.hostio.labels == ["hostio"]
    assert settings.hostio.marking_refs == "TLP:WHITE"


def test_settings_should_migrate_deprecated_tlp_max():
    # Given: The deprecated HOSTIO_TLP_MAX variable
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "hostio": {"token": VALID_TOKEN, "tlp_max": "TLP:AMBER"},
        }
    )

    # When: We create a ConnectorSettings instance
    with pytest.warns(UserWarning):
        settings = FakeConnectorSettings()

    # Then: The value is moved to CONNECTOR_MAX_TLP
    assert settings.connector.max_tlp == TLPLevel.AMBER


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param({}, "settings", id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "hostio": {},
            },
            "hostio.token",
            id="missing_hostio_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "hostio": {"token": "not-a-valid-token"},
            },
            "hostio.token",
            id="invalid_hostio_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "hostio": {"token": VALID_TOKEN, "limit": "five"},
            },
            "hostio.limit",
            id="invalid_hostio_limit",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "hostio": {"token": VALID_TOKEN, "marking_refs": "TLP:PURPLE"},
            },
            "hostio.marking_refs",
            id="invalid_hostio_marking_refs",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    # Given: Invalid input
    FakeConnectorSettings = _fake_settings(settings_dict)

    # When/Then: We create a ConnectorSettings instance with invalid input data
    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration.") in str(err)
